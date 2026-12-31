package rbacmaterialize

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"

	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/orchestrator/gitprovider"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/types"
)

// SemanticTenancy reads pure organization/team state for native materialization.
type SemanticTenancy interface {
	GetTenantByID(ctx context.Context, id string) (*types.Organization, error)
	ListTeams(ctx context.Context, orgID string) ([]types.Team, error)
}

// SemanticClusterLister enumerates exact cluster targets.
type SemanticClusterLister interface {
	ListClusters(ctx context.Context, orgID string) ([]types.Cluster, error)
}

// SemanticClusterAccessReader is satisfied by iam.ClusterAccessApplication.
type SemanticClusterAccessReader interface {
	ListClusterAccessGrants(ctx context.Context, orgID, clusterID string) ([]iam.ClusterAccessGrant, error)
}

// ClusterGitRepoResolver resolves one cluster's bound-or-default baseline repo.
type ClusterGitRepoResolver interface {
	ResolveClusterGitRepo(ctx context.Context, orgID, clusterID string) (*types.TenantGitRepo, error)
}

// SemanticHandler renders current native grant state without legacy role events.
type SemanticHandler struct {
	tenancy      SemanticTenancy
	clusters     SemanticClusterLister
	grants       SemanticClusterAccessReader
	git          gitprovider.Provider
	log          *slog.Logger
	stateRepoOrg string
	repos        ClusterGitRepoResolver
}

func NewSemanticHandler(tenancyService SemanticTenancy, clusters SemanticClusterLister, grants SemanticClusterAccessReader, git gitprovider.Provider, log *slog.Logger) (*SemanticHandler, error) {
	if tenancyService == nil || clusters == nil || grants == nil || git == nil {
		return nil, errors.New("rbacmaterialize: semantic handler dependencies are required")
	}
	if log == nil {
		log = slog.Default()
	}
	return &SemanticHandler{tenancy: tenancyService, clusters: clusters, grants: grants, git: git, log: log}, nil
}

func (h *SemanticHandler) WithStateRepoOrg(org string) *SemanticHandler {
	h.stateRepoOrg = org
	return h
}

func (h *SemanticHandler) WithClusterGitRepos(repos ClusterGitRepoResolver) *SemanticHandler {
	h.repos = repos
	return h
}

func (h *SemanticHandler) EventTypes() []string {
	return []string{
		types.EventTenantCreated, types.EventTeamCreated, types.EventTeamDeleted,
		types.EventClusterCreated, types.EventClusterRegistered, types.EventClusterRevoked,
		types.EventClusterCordoned, types.EventClusterUncordoned, types.EventClusterDecommissioned, types.EventClusterDeleted,
		iam.EventClusterAccessGrantsChanged,
	}
}

type semanticRenderTarget struct {
	clusterID string
	repo      string
	branch    string
	policy    types.CommitPolicy
	files     []gitprovider.File
}

func (h *SemanticHandler) Handle(ctx context.Context, ev *types.OutboxEvent) error {
	if ev == nil {
		return errors.New("rbacmaterialize: semantic event is nil")
	}
	var payload struct {
		OrgID     string `json:"orgId"`
		ClusterID string `json:"clusterId"`
	}
	if err := json.Unmarshal(ev.Payload, &payload); err != nil {
		return fmt.Errorf("rbacmaterialize: semantic payload: %w", err)
	}
	if payload.OrgID == "" {
		return fmt.Errorf("rbacmaterialize: semantic event %s carries no orgId", ev.EventType)
	}
	org, err := h.tenancy.GetTenantByID(ctx, payload.OrgID)
	if errors.Is(err, tenancy.ErrOrgNotFound) {
		h.log.Info("rbacmaterialize: semantic skip, org gone", "org", payload.OrgID, "event", ev.EventType)
		return nil
	}
	if err != nil {
		return fmt.Errorf("rbacmaterialize: semantic load org: %w", err)
	}
	clusters, err := h.clusters.ListClusters(ctx, org.ID)
	if err != nil {
		return fmt.Errorf("rbacmaterialize: semantic list clusters: %w", err)
	}
	teams, err := h.tenancy.ListTeams(ctx, org.ID)
	if err != nil {
		return fmt.Errorf("rbacmaterialize: semantic list teams: %w", err)
	}
	targets := make([]semanticRenderTarget, 0, len(clusters))
	for _, cluster := range clusters {
		if payload.ClusterID != "" && cluster.ID != payload.ClusterID {
			continue
		}
		grants, err := h.grants.ListClusterAccessGrants(ctx, org.ID, cluster.ID)
		if err != nil {
			return fmt.Errorf("rbacmaterialize: semantic list grants for %s: %w", cluster.ID, err)
		}
		files, err := RenderClusterAccessRBAC(org.Slug, cluster.ID, teams, grants)
		if err != nil {
			return err
		}
		repo, branch, policy, err := h.target(ctx, org, cluster.ID)
		if err != nil {
			return err
		}
		targets = append(targets, semanticRenderTarget{clusterID: cluster.ID, repo: repo, branch: branch, policy: policy, files: files})
	}
	if payload.ClusterID != "" && len(targets) == 0 {
		return fmt.Errorf("rbacmaterialize: semantic event cluster %s was not found in org %s", payload.ClusterID, org.ID)
	}
	return h.commitTargets(ctx, org, targets)
}

func (h *SemanticHandler) target(ctx context.Context, org *types.Organization, clusterID string) (repo, branch string, policy types.CommitPolicy, err error) {
	repo, branch, policy = org.Slug+"-inari-state", "main", types.CommitPolicyDirect
	if h.stateRepoOrg != "" {
		repo = h.stateRepoOrg + "/" + repo
	}
	if h.repos != nil {
		row, err := h.repos.ResolveClusterGitRepo(ctx, org.ID, clusterID)
		if err != nil {
			return "", "", "", fmt.Errorf("rbacmaterialize: semantic resolve repository for %s: %w", clusterID, err)
		}
		if row != nil {
			if row.Repo != "" {
				repo = row.Repo
			}
			if row.BaseBranch != "" {
				branch = row.BaseBranch
			}
			if row.CommitPolicy != "" {
				policy = row.CommitPolicy
			}
		}
	}
	return repo, branch, policy, nil
}

func (h *SemanticHandler) commitTargets(ctx context.Context, org *types.Organization, targets []semanticRenderTarget) error {
	sort.Slice(targets, func(i, j int) bool { return targets[i].clusterID < targets[j].clusterID })
	byDestination := map[string]int{}
	for index := range targets {
		key := targets[index].repo + "\x00" + targets[index].branch
		if previous, exists := byDestination[key]; exists {
			other := targets[previous]
			if other.policy != targets[index].policy || !sameGitFiles(other.files, targets[index].files) {
				return fmt.Errorf("rbacmaterialize: clusters %s and %s require conflicting desired state in %s/%s", other.clusterID, targets[index].clusterID, targets[index].repo, targets[index].branch)
			}
			continue
		}
		byDestination[key] = index
	}
	destinations := make([]string, 0, len(byDestination))
	for destination := range byDestination {
		destinations = append(destinations, destination)
	}
	sort.Strings(destinations)
	for _, destination := range destinations {
		if err := h.commitTarget(ctx, org, targets[byDestination[destination]]); err != nil {
			return err
		}
	}
	return nil
}

func sameGitFiles(left, right []gitprovider.File) bool {
	if len(left) != len(right) {
		return false
	}
	leftByPath := map[string]string{}
	rightByPath := map[string]string{}
	for _, file := range left {
		leftByPath[file.Path] = string(file.Content)
	}
	for _, file := range right {
		rightByPath[file.Path] = string(file.Content)
	}
	if len(leftByPath) != len(rightByPath) {
		return false
	}
	for path, content := range leftByPath {
		if rightByPath[path] != content {
			return false
		}
	}
	return true
}

func (h *SemanticHandler) commitTarget(ctx context.Context, org *types.Organization, target semanticRenderTarget) error {
	cloneURL, err := h.git.EnsureRepo(ctx, target.repo)
	if err != nil {
		return fmt.Errorf("rbacmaterialize: semantic ensure repo %s: %w", target.repo, err)
	}
	files := append([]gitprovider.File(nil), target.files...)
	if root, err := h.git.ReadFile(ctx, target.repo, target.branch, RootAppPath); err != nil {
		return fmt.Errorf("rbacmaterialize: semantic read root app: %w", err)
	} else if root == "" {
		files = append(files, RenderRootApp(cloneURL))
	}
	files, err = semanticChangedFiles(ctx, h.git, target.repo, target.branch, files)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return nil
	}
	message := "chore(rbac): tenant " + org.Slug + " native cluster access"
	if target.policy == types.CommitPolicyPullRequest {
		if _, err := h.git.OpenPR(ctx, target.repo, target.branch, message, "", files); err != nil {
			return fmt.Errorf("rbacmaterialize: semantic open PR on %s: %w", target.repo, err)
		}
		return nil
	}
	if _, err := h.git.CommitFiles(ctx, target.repo, target.branch, files, message); err != nil {
		return fmt.Errorf("rbacmaterialize: semantic commit to %s: %w", target.repo, err)
	}
	return nil
}

func semanticChangedFiles(ctx context.Context, git gitprovider.Provider, repo, branch string, files []gitprovider.File) ([]gitprovider.File, error) {
	changed := make([]gitprovider.File, 0, len(files))
	empty := make([]gitprovider.File, 0)
	for _, file := range files {
		current, err := git.ReadFile(ctx, repo, branch, file.Path)
		if err != nil {
			return nil, fmt.Errorf("rbacmaterialize: semantic read %s on %s: %w", file.Path, repo, err)
		}
		if current == string(file.Content) {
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

var _ interface {
	EventTypes() []string
	Handle(ctx context.Context, ev *types.OutboxEvent) error
} = (*SemanticHandler)(nil)
