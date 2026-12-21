package rbacmaterialize

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"github.com/7K-Inari/inari-server/internal/orchestrator/gitprovider"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/types"
)

// Tenancy is the tenancy seam the handler needs (satisfied by
// tenancy.Service).
type Tenancy interface {
	GetTenantByID(ctx context.Context, id string) (*types.Organization, error)
	ListTeams(ctx context.Context, orgID string) ([]types.Team, error)
	ListRoles(ctx context.Context, orgID string) ([]types.Role, error)
}

// GitRepos is the sole configured repository seam: the org's default row is
// the authoritative baseline target when present; team rows feed optional
// per-team writes.
type GitRepos interface {
	GetDefaultGitRepo(ctx context.Context, orgID string) (*types.TenantGitRepo, error)
	ListTeamGitRepos(ctx context.Context, orgID string) ([]*types.TenantGitRepo, error)
}

// Handler implements audit.Handler for RBAC-relevant lifecycle events
// (plan §7.1): every event triggers a full desired-state re-render and
// commit of the tenant's anchor ClusterRoles + group bindings into the
// tenant state repo, so role changes, team adds and team removes all
// converge. The render is deterministic, so redelivery after a partial
// failure produces either a no-op commit or the same content — safe under
// the dispatcher's at-least-once delivery.
type Handler struct {
	tenancy Tenancy
	git     gitprovider.Provider
	log     *slog.Logger
	// stateRepoOrg prefixes the fallback <slug>-inari-state repo with the
	// platform git owner (e.g. "7k-group") for providers that require
	// owner-qualified repo names (github). Empty keeps the bare
	// convention (fake/local providers).
	stateRepoOrg string
	// repos is the registry seam; nil means use only the platform convention.
	repos GitRepos
	// teamWrites enables the opt-in per-team repo path
	// (teams/<team>/rbac/ in each team-scope repo). Default off.
	teamWrites bool
}

// NewHandler wires the outbox consumer; a nil logger uses slog.Default.
func NewHandler(ten Tenancy, git gitprovider.Provider, log *slog.Logger) *Handler {
	if log == nil {
		log = slog.Default()
	}
	return &Handler{tenancy: ten, git: git, log: log}
}

// WithStateRepoOrg sets the git owner for the fallback tenant state repo
// (INARI_GIT_STATE_REPO_ORG).
func (h *Handler) WithStateRepoOrg(org string) *Handler {
	h.stateRepoOrg = org
	return h
}

// WithGitRepos attaches the registry seam (Feature A): the default repo row
// becomes the authoritative baseline target.
func (h *Handler) WithGitRepos(repos GitRepos) *Handler {
	h.repos = repos
	return h
}

// WithTeamRepoWrites opts into per-team repo writes (teams/<team>/rbac/ in
// each team-scope repo). Requires WithGitRepos.
func (h *Handler) WithTeamRepoWrites() *Handler {
	h.teamWrites = true
	return h
}

// EventTypes implements audit.Handler.
func (h *Handler) EventTypes() []string {
	return []string{
		types.EventRBACMappingsUpdated,
		types.EventTenantCreated,
		types.EventTeamCreated,
		types.EventTeamDeleted,
		types.EventRoleCreated,
		types.EventRoleUpdated,
		types.EventRoleDeleted,
	}
}

// Handle re-renders and commits the tenant RBAC bundle. Unknown orgs
// (already deleted) are skipped without error — retrying would never
// succeed. Git and store errors propagate so the dispatcher retries.
func (h *Handler) Handle(ctx context.Context, ev *types.OutboxEvent) error {
	var p struct {
		OrgID string `json:"orgId"`
	}
	if err := json.Unmarshal(ev.Payload, &p); err != nil {
		return fmt.Errorf("rbacmaterialize: payload: %w", err)
	}
	if p.OrgID == "" {
		return fmt.Errorf("rbacmaterialize: event %s carries no orgId", ev.EventType)
	}
	org, err := h.tenancy.GetTenantByID(ctx, p.OrgID)
	if errors.Is(err, tenancy.ErrOrgNotFound) {
		h.log.Info("rbacmaterialize: skipped, org gone", "org", p.OrgID, "event", ev.EventType)
		return nil
	}
	if err != nil {
		return fmt.Errorf("rbacmaterialize: load org: %w", err)
	}
	teams, err := h.tenancy.ListTeams(ctx, org.ID)
	if err != nil {
		return fmt.Errorf("rbacmaterialize: list teams: %w", err)
	}
	roles, err := h.tenancy.ListRoles(ctx, org.ID)
	if err != nil {
		return fmt.Errorf("rbacmaterialize: list roles: %w", err)
	}
	repo, branch, policy := h.target(ctx, org)
	files := RenderTenantRBAC(org.Slug, roles, teams)
	cloneURL, err := h.git.EnsureRepo(ctx, repo)
	if err != nil {
		return fmt.Errorf("rbacmaterialize: ensure repo %s: %w", repo, err)
	}
	// Repos created outside the tenant zone flow have no ArgoCD root app;
	// seed it once so the tenant-local ArgoCD actually syncs baseline/.
	// An existing root app (TZF-managed) is never overwritten.
	if root, err := h.git.ReadFile(ctx, repo, branch, RootAppPath); err != nil {
		return fmt.Errorf("rbacmaterialize: read root app: %w", err)
	} else if root == "" {
		files = append(files, RenderRootApp(cloneURL))
	}
	files, err = h.changedFiles(ctx, repo, branch, files)
	if err != nil {
		return err
	}
	if len(files) > 0 {
		message := "chore(rbac): tenant " + org.Slug + " cluster roles and group bindings"
		if policy == types.CommitPolicyPullRequest {
			if _, err := h.git.OpenPR(ctx, repo, branch, message, "", files); err != nil {
				return fmt.Errorf("rbacmaterialize: open PR on %s: %w", repo, err)
			}
		} else if _, err := h.git.CommitFiles(ctx, repo, branch, files, message); err != nil {
			return fmt.Errorf("rbacmaterialize: commit to %s: %w", repo, err)
		}
	}
	if h.teamWrites && h.repos != nil {
		if err := h.writeTeamRepos(ctx, org, teams); err != nil {
			return err
		}
	}
	return nil
}

// writeTeamRepos commits each team-scope repo's own bindings to
// teams/<team>/rbac/ (opt-in, Feature A). Only teams that own a repo row
// get a write; the commit policy follows the row.
func (h *Handler) writeTeamRepos(ctx context.Context, org *types.Organization, teams []types.Team) error {
	rows, err := h.repos.ListTeamGitRepos(ctx, org.ID)
	if err != nil {
		return fmt.Errorf("rbacmaterialize: list team repos: %w", err)
	}
	if len(rows) == 0 {
		return nil
	}
	byID := map[string]types.Team{}
	for _, t := range teams {
		byID[t.ID] = t
	}
	for _, row := range rows {
		team, ok := byID[row.TeamID]
		if !ok {
			// Repo without a matching team (deleted team → SET NULL) —
			// nothing to render for it.
			continue
		}
		if _, err := h.git.EnsureRepo(ctx, row.Repo); err != nil {
			return fmt.Errorf("rbacmaterialize: ensure team repo %s: %w", row.Repo, err)
		}
		files := RenderTeamRBAC(org.Slug, team)
		files, err = h.changedFiles(ctx, row.Repo, row.BaseBranch, files)
		if err != nil {
			return err
		}
		if len(files) == 0 {
			continue
		}
		message := "chore(rbac): tenant " + org.Slug + " team " + team.Name + " bindings"
		if row.CommitPolicy == types.CommitPolicyPullRequest {
			if _, err := h.git.OpenPR(ctx, row.Repo, row.BaseBranch, message, "", files); err != nil {
				return fmt.Errorf("rbacmaterialize: open PR on %s: %w", row.Repo, err)
			}
			continue
		}
		if _, err := h.git.CommitFiles(ctx, row.Repo, row.BaseBranch, files, message); err != nil {
			return fmt.Errorf("rbacmaterialize: commit to %s: %w", row.Repo, err)
		}
	}
	return nil
}

func (h *Handler) changedFiles(ctx context.Context, repo, branch string, files []gitprovider.File) ([]gitprovider.File, error) {
	changed := make([]gitprovider.File, 0, len(files))
	empty := make([]gitprovider.File, 0)
	for _, file := range files {
		current, err := h.git.ReadFile(ctx, repo, branch, file.Path)
		if err != nil {
			return nil, fmt.Errorf("rbacmaterialize: read %s on %s: %w", file.Path, repo, err)
		}
		if current == string(file.Content) {
			// ReadFile cannot distinguish a missing file from a present empty
			// file. Preserve empty rendered files alongside real changes, but
			// do not let them force a commit when everything else converged.
			if current == "" {
				empty = append(empty, file)
			}
			continue
		}
		changed = append(changed, file)
	}
	if len(changed) == 0 {
		return nil, nil
	}
	return append(changed, empty...), nil
}

// target resolves repo/branch/policy for the baseline write: the registry's
// default row wins when present; otherwise the platform convention
// (<slug>-inari-state, main, direct; owner-qualified with stateRepoOrg).
func (h *Handler) target(ctx context.Context, org *types.Organization) (repo, branch string, policy types.CommitPolicy) {
	repo, branch, policy = org.Slug+"-inari-state", "main", types.CommitPolicyDirect
	if h.stateRepoOrg != "" {
		repo = h.stateRepoOrg + "/" + repo
	}
	if h.repos != nil {
		row, err := h.repos.GetDefaultGitRepo(ctx, org.ID)
		if err == nil && row != nil {
			if row.Repo != "" {
				repo = row.Repo
			}
			if row.BaseBranch != "" {
				branch = row.BaseBranch
			}
			if row.CommitPolicy != "" {
				policy = row.CommitPolicy
			}
			return repo, branch, policy
		}
		if err != nil {
			h.log.Warn("rbacmaterialize: default repo lookup failed, falling back", "org", org.ID, "error", err)
		}
	}
	return repo, branch, policy
}
