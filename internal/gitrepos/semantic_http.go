package gitrepos

import (
	"context"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/types"
)

func (h *SemanticHandler) RegisterRoutes(api huma.API) {
	huma.Register(api, huma.Operation{OperationID: "listGitRepos", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/git-repos", Summary: "List the org's registered GitOps repos (team-filtered)", Security: httpserver.SecurityRequirement()}, h.list)
	huma.Register(api, huma.Operation{OperationID: "registerGitRepo", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/git-repos", Summary: "Register an existing git repo (validates the GitHub App is installed)", Security: httpserver.SecurityRequirement()}, h.register)
	huma.Register(api, huma.Operation{OperationID: "getGitRepo", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/git-repos/{id}", Summary: "Repo detail + provider health probe", Security: httpserver.SecurityRequirement()}, h.get)
	huma.Register(api, huma.Operation{OperationID: "updateGitRepo", Method: http.MethodPatch, Path: "/api/v1/tenants/{org}/git-repos/{id}", Summary: "Update repo policy/branch/team or promote to the org default", Security: httpserver.SecurityRequirement()}, h.update)
	huma.Register(api, huma.Operation{OperationID: "unregisterGitRepo", Method: http.MethodDelete, Path: "/api/v1/tenants/{org}/git-repos/{id}", Summary: "Unregister a repo (guarded; force with mode=orphan|teardown)", Security: httpserver.SecurityRequirement()}, h.unregister)
	huma.Register(api, huma.Operation{OperationID: "ensureGitRepoWebhook", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/git-repos/{id}/webhook", Summary: "(Re)provision the repo's webhook (rotates the secret)", Security: httpserver.SecurityRequirement()}, h.ensureWebhook)
}

type semanticGitRepoListInput struct {
	Org    string `path:"org"`
	Limit  int    `query:"limit" minimum:"1" maximum:"100" default:"50"`
	Cursor string `query:"cursor" maxLength:"2048"`
}

type semanticGitRepoListOutput struct {
	Body struct {
		Repos      []*types.TenantGitRepo `json:"repos"`
		NextCursor string                 `json:"nextCursor,omitempty"`
	}
}

func (h *SemanticHandler) list(ctx context.Context, in *semanticGitRepoListInput) (*semanticGitRepoListOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	privileged, err := h.checkOrganization(ctx, id, org.ID, "organization.settings.write")
	if err != nil {
		return nil, err
	}
	teams, err := h.callerTeams(ctx, id, org.ID)
	if err != nil {
		return nil, err
	}
	repos, next, err := h.listSemanticRepos(ctx, org.ID, teams, privileged, in.Limit, in.Cursor)
	if errors.Is(err, errSemanticGitRepoCursor) {
		return nil, huma.Error400BadRequest("cursor is invalid or does not match the repository query")
	}
	if err != nil {
		return nil, err
	}
	out := &semanticGitRepoListOutput{}
	out.Body.Repos, out.Body.NextCursor = repos, next
	if out.Body.Repos == nil {
		out.Body.Repos = []*types.TenantGitRepo{}
	}
	return out, nil
}

func (h *SemanticHandler) register(ctx context.Context, in *registerInput) (*repoOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.settings.write")
	if err != nil {
		return nil, err
	}
	row, err := h.svc.Register(ctx, org.ID, RegisterInput{
		Name: in.Body.Name, Repo: in.Body.Repo, Provider: in.Body.Provider, Scope: types.GitRepoScope(in.Body.Scope),
		TeamID: in.Body.TeamID, CommitPolicy: types.CommitPolicy(in.Body.CommitPolicy), BaseBranch: in.Body.BaseBranch, IsDefault: in.Body.IsDefault,
	}, "user:"+id.Subject)
	if err != nil {
		return nil, repoError(err)
	}
	out := &repoOutput{}
	out.Body.Repo = row
	out.Body.WebhookStatus = h.svc.WebhookProvisioningStatus(row)
	return out, nil
}

func (h *SemanticHandler) get(ctx context.Context, in *getInput) (*repoOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	row, err := h.svc.Get(ctx, org.ID, in.ID)
	if err != nil {
		return nil, repoError(err)
	}
	privileged, err := h.checkOrganization(ctx, id, org.ID, "organization.settings.write")
	if err != nil {
		return nil, err
	}
	teams, err := h.callerTeams(ctx, id, org.ID)
	if err != nil {
		return nil, err
	}
	if !h.canSeeRepo(row, teams, privileged) {
		return nil, huma.Error404NotFound("git repo not found")
	}
	out := &repoOutput{}
	out.Body.Repo = row
	out.Body.Status = h.svc.Probe(ctx, row)
	out.Body.WebhookStatus = h.svc.WebhookProvisioningStatus(row)
	return out, nil
}

func (h *SemanticHandler) update(ctx context.Context, in *updateInput) (*repoOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	row, err := h.svc.Get(ctx, org.ID, in.ID)
	if err != nil {
		return nil, repoError(err)
	}
	teams, err := h.callerTeams(ctx, id, org.ID)
	if err != nil {
		return nil, err
	}
	settingsWrite, err := h.checkOrganization(ctx, id, org.ID, "organization.settings.write")
	if err != nil {
		return nil, err
	}
	needsSettings := in.Body.IsDefault != nil || in.Body.TeamID != nil || row.Scope == types.GitRepoScopePlatform
	if needsSettings && !settingsWrite {
		return nil, huma.Error403Forbidden("insufficient permissions")
	}
	if !needsSettings && !settingsWrite {
		allowed := false
		if row.Scope == types.GitRepoScopeTeam {
			// ORG_WIDE_RESOURCE_INSTANCE_CREATE: shared repo policy/branch affects every target.
			create, err := h.checkOrganization(ctx, id, org.ID, "resource_instances.create")
			if err != nil {
				return nil, err
			}
			for _, team := range teams {
				if create && team == row.TeamID {
					allowed = true
					break
				}
			}
		}
		if !allowed {
			return nil, huma.Error403Forbidden("insufficient permissions")
		}
	}
	updated, err := h.svc.Update(ctx, org.ID, in.ID, PatchInput{
		Name: in.Body.Name, CommitPolicy: in.Body.CommitPolicy, BaseBranch: in.Body.BaseBranch, TeamID: in.Body.TeamID, IsDefault: in.Body.IsDefault,
	}, "user:"+id.Subject)
	if err != nil {
		return nil, repoError(err)
	}
	out := &repoOutput{}
	out.Body.Repo = updated
	out.Body.WebhookStatus = h.svc.WebhookProvisioningStatus(updated)
	return out, nil
}

func (h *SemanticHandler) unregister(ctx context.Context, in *unregisterInput) (*unregisterOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.settings.write")
	if err != nil {
		return nil, err
	}
	if err := h.svc.Unregister(ctx, org.ID, in.ID, in.Force, UnregisterMode(in.Mode), "user:"+id.Subject); err != nil {
		return nil, repoError(err)
	}
	out := &unregisterOutput{}
	out.Body.Unregistered, out.Body.Mode = true, in.Mode
	return out, nil
}

func (h *SemanticHandler) ensureWebhook(ctx context.Context, in *getInput) (*webhookOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.settings.write")
	if err != nil {
		return nil, err
	}
	status, err := h.svc.EnsureWebhook(ctx, org.ID, in.ID, "user:"+id.Subject)
	if err != nil {
		return nil, repoError(err)
	}
	out := &webhookOutput{}
	out.Body.Provisioned, out.Body.HookURL = status.Provisioned, status.HookURL
	return out, nil
}
