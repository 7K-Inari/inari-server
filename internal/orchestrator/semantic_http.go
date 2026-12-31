package orchestrator

import (
	"context"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/catalog"
	"github.com/7K-Inari/inari-server/internal/clusterregistry"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/inventory"
	gitgithub "github.com/7K-Inari/inari-server/internal/orchestrator/gitprovider/github"
	"github.com/7K-Inari/inari-server/internal/orgauth"
	"github.com/7K-Inari/inari-server/internal/types"
)

// SemanticHandler is the unregistered ModelV2 orchestrator REST adapter.
type SemanticHandler struct {
	svc          *Service
	tenants      TenantResolver
	authorizer   authz.SemanticAuthorizer
	teams        TeamLister
	repos        RepoGetter
	instances    InstanceGetter
	legacyHelper *Handler
}

func NewSemanticHandler(svc *Service, tenants TenantResolver, authorizer authz.SemanticAuthorizer, semanticCatalog SemanticCatalog, registrationOnly ...bool) (*SemanticHandler, error) {
	if len(registrationOnly) > 1 {
		return nil, errors.New("orchestrator: invalid registration mode")
	}
	if len(registrationOnly) == 1 && registrationOnly[0] {
		return &SemanticHandler{legacyHelper: NewHandler(nil, tenants, nil)}, nil
	}
	semantic, err := NewSemanticService(svc, authorizer, semanticCatalog)
	if err != nil {
		return nil, err
	}
	return &SemanticHandler{svc: semantic, tenants: tenants, authorizer: authorizer, legacyHelper: NewHandler(semantic, tenants, nil)}, nil
}

func (h *SemanticHandler) WithRepoWriteEnforcement(teams TeamLister, repos RepoGetter, instances InstanceGetter) *SemanticHandler {
	h.teams, h.repos, h.instances = teams, repos, instances
	return h
}

func (h *SemanticHandler) WithAllowedAPIBases(bases []string) *SemanticHandler {
	h.legacyHelper.WithAllowedAPIBases(bases)
	return h
}

func (h *SemanticHandler) authorize(ctx context.Context, slug string, action authz.Action) (*types.Organization, *authn.Identity, error) {
	return orgauth.AuthorizeSemantic(ctx, h.tenants, h.authorizer, slug, action)
}

func (h *SemanticHandler) checkSettings(ctx context.Context, id *authn.Identity, orgID string) (bool, error) {
	request, err := orgauth.OrganizationCheckRequest(orgID, id.Subject, "organization.settings.write")
	if err != nil {
		return false, err
	}
	return h.authorizer.Check(ctx, request)
}

func (h *SemanticHandler) enforceRepoWrite(ctx context.Context, id *authn.Identity, orgID, repoID string) error {
	if repoID == "" || h.teams == nil || h.repos == nil {
		return nil
	}
	row, err := h.repos.GetGitRepo(ctx, orgID, repoID)
	if errors.Is(err, inventory.ErrRepoNotFound) {
		return huma.Error404NotFound("git repo not found")
	}
	if err != nil {
		return err
	}
	if row.Scope == types.GitRepoScopePlatform {
		return nil
	}
	allowed, err := h.checkSettings(ctx, id, orgID)
	if err != nil {
		return err
	}
	if allowed {
		return nil
	}
	teams, err := h.teams.ListTeams(ctx, orgID)
	if err != nil {
		return err
	}
	for _, team := range authn.CallerTeamIDs(id, teams) {
		if team == row.TeamID {
			return nil
		}
	}
	return huma.Error403Forbidden("not a member of the team that owns this repo")
}

func (h *SemanticHandler) EnforceRepoWrite(ctx context.Context, id *authn.Identity, orgID, repoID string) error {
	return h.enforceRepoWrite(ctx, id, orgID, repoID)
}

func (h *SemanticHandler) enforceRecordedRepoWrite(ctx context.Context, id *authn.Identity, orgID, instanceID string) error {
	if h.instances == nil {
		return nil
	}
	instance, err := h.instances.GetInstance(ctx, instanceID)
	if errors.Is(err, inventory.ErrInstanceNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if instance.OrgID != orgID {
		return nil
	}
	return h.enforceRepoWrite(ctx, id, orgID, instance.RepoID)
}

func (h *SemanticHandler) EnforceRecordedRepoWrite(ctx context.Context, id *authn.Identity, orgID, instanceID string) error {
	return h.enforceRecordedRepoWrite(ctx, id, orgID, instanceID)
}

func (h *SemanticHandler) authorizeInstance(ctx context.Context, org *types.Organization, id *authn.Identity, instanceID string, action authz.Action) error {
	err := h.svc.authorizeSemanticInstance(ctx, org.ID, id.Subject, instanceID, action)
	if errors.Is(err, inventory.ErrInstanceNotFound) {
		return huma.Error404NotFound("instance not found")
	}
	if errors.Is(err, ErrDeploymentPermissionDenied) {
		return huma.Error403Forbidden("insufficient permissions")
	}
	return err
}

func (h *SemanticHandler) RegisterRoutes(api huma.API) {
	huma.Register(api, huma.Operation{OperationID: "deployCatalogItem", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/deploys", Summary: "Deploy a catalog item to a cluster", Security: httpserver.SecurityRequirement()}, h.deploy)
	huma.Register(api, huma.Operation{OperationID: "upgradeInstance", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/instances/{id}/upgrade", Summary: "One-click upgrade of an instance to a newer catalog version", Security: httpserver.SecurityRequirement()}, h.upgrade)
	huma.Register(api, huma.Operation{OperationID: "updateInstance", Method: http.MethodPatch, Path: "/api/v1/tenants/{org}/instances/{id}", Summary: "Update an instance's spec (re-render at the current version)", Security: httpserver.SecurityRequirement()}, h.updateInstance)
	huma.Register(api, huma.Operation{OperationID: "deleteInstance", Method: http.MethodDelete, Path: "/api/v1/tenants/{org}/instances/{id}", Summary: "Undeploy an instance (delete desired state + inventory row)", Security: httpserver.SecurityRequirement()}, h.deleteInstance)
	huma.Register(api, huma.Operation{OperationID: "rollbackInstance", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/instances/{id}/rollback", Summary: "Rollback an instance to an explicit earlier catalog version", Security: httpserver.SecurityRequirement()}, h.rollback)
	huma.Register(api, huma.Operation{OperationID: "instanceDiff", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/instances/{id}/diff", Summary: "Diff preview data for an upgrade", Security: httpserver.SecurityRequirement()}, h.diff)
	huma.Register(api, huma.Operation{OperationID: "setTenantGitConfig", Method: http.MethodPut, Path: "/api/v1/tenants/{org}/git-config", Summary: "Set the tenant state repo + commit policy (platform engineer)", Security: httpserver.SecurityRequirement()}, h.setGitConfig)
	huma.Register(api, huma.Operation{OperationID: "getTenantGitConfig", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/git-config", Summary: "Read the tenant state repo config", Security: httpserver.SecurityRequirement()}, h.getGitConfig)
}

func semanticDeployHTTPError(err error) error {
	if targetErr := resourceTargetError(err); targetErr != nil {
		return targetErr
	}
	if mapped := admissionHTTPError(err); mapped != nil {
		return mapped
	}
	var violation *PolicyViolationError
	if errors.As(err, &violation) {
		return huma.Error422UnprocessableEntity(violation.Error())
	}
	var notInstalled *gitgithub.ErrAppNotInstalled
	if errors.As(err, &notInstalled) {
		return huma.NewError(http.StatusPreconditionFailed, notInstalled.Error())
	}
	var revoked *gitgithub.ErrAppCredentialsRevoked
	if errors.As(err, &revoked) {
		return huma.NewError(http.StatusBadGateway, revoked.Error())
	}
	switch {
	case errors.Is(err, ErrNoGitConfig), errors.Is(err, ErrClusterNotActive), errors.Is(err, ErrInstanceExists):
		return huma.Error409Conflict(err.Error())
	case errors.Is(err, inventory.ErrRepoNotFound):
		return huma.Error404NotFound("git repo not found")
	case errors.Is(err, clusterregistry.ErrClusterNotFound), errors.Is(err, ErrClusterMismatch):
		return huma.Error404NotFound("cluster not found")
	case errors.Is(err, catalog.ErrItemNotFound):
		return huma.Error404NotFound("catalog item not found")
	case errors.Is(err, catalog.ErrVersionNotFound):
		return huma.Error404NotFound("catalog item version not found")
	case errors.Is(err, ErrRepoMismatch):
		return huma.Error422UnprocessableEntity(err.Error())
	}
	return err
}

func (h *SemanticHandler) deploy(ctx context.Context, in *deployInput) (*deployOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if invalidDeployInput(in) {
		return nil, huma.Error400BadRequest("deployment request contains invalid text")
	}
	if err := h.enforceRepoWrite(ctx, id, org.ID, in.Body.RepoID); err != nil {
		return nil, err
	}
	result, err := h.svc.Deploy(ctx, DeployRequest{
		OrgID: org.ID, ClusterID: in.Body.ClusterID, ItemID: in.Body.ItemID, Version: in.Body.Version, Channel: in.Body.Channel,
		Name: in.Body.Name, Namespace: in.Body.Namespace, OwnerTeam: in.Body.OwnerTeam, Spec: in.Body.Spec,
		Requester: "user:" + id.Subject, RepoID: in.Body.RepoID,
	})
	if err != nil {
		return nil, semanticDeployHTTPError(err)
	}
	out := &deployOutput{}
	out.Body.Deploy = *result
	return out, nil
}

func (h *SemanticHandler) upgrade(ctx context.Context, in *upgradeInput) (*deployOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if err := h.authorizeInstance(ctx, org, id, in.ID, "resource_instances.update"); err != nil {
		return nil, err
	}
	if err := h.enforceRecordedRepoWrite(ctx, id, org.ID, in.ID); err != nil {
		return nil, err
	}
	result, err := h.svc.Upgrade(ctx, org.ID, in.ID, in.Body.ToVersion, in.Body.RepoID, "user:"+id.Subject)
	if err != nil {
		return nil, semanticDeployHTTPError(err)
	}
	out := &deployOutput{}
	out.Body.Deploy = *result
	return out, nil
}

func (h *SemanticHandler) updateInstance(ctx context.Context, in *updateInstanceInput) (*deployOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if len(in.Body.Spec) == 0 {
		return nil, huma.Error422UnprocessableEntity("spec is required")
	}
	if err := h.authorizeInstance(ctx, org, id, in.ID, "resource_instances.update"); err != nil {
		return nil, err
	}
	if err := h.enforceRecordedRepoWrite(ctx, id, org.ID, in.ID); err != nil {
		return nil, err
	}
	result, err := h.svc.UpdateSpec(ctx, org.ID, in.ID, in.Body.Spec, in.Body.RepoID, "user:"+id.Subject)
	if err != nil {
		return nil, instanceMutationError(err)
	}
	out := &deployOutput{}
	out.Body.Deploy = *result
	return out, nil
}

func (h *SemanticHandler) deleteInstance(ctx context.Context, in *deleteInstanceInput) (*deployOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if err := h.authorizeInstance(ctx, org, id, in.ID, "resource_instances.delete"); err != nil {
		return nil, err
	}
	if err := h.enforceRecordedRepoWrite(ctx, id, org.ID, in.ID); err != nil {
		return nil, err
	}
	result, err := h.svc.DeleteInstance(ctx, org.ID, in.ID, "user:"+id.Subject)
	if err != nil {
		return nil, instanceMutationError(err)
	}
	out := &deployOutput{}
	out.Body.Deploy = *result
	return out, nil
}

func (h *SemanticHandler) rollback(ctx context.Context, in *rollbackInput) (*deployOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if err := h.authorizeInstance(ctx, org, id, in.ID, "resource_instances.rollback"); err != nil {
		return nil, err
	}
	if err := h.enforceRecordedRepoWrite(ctx, id, org.ID, in.ID); err != nil {
		return nil, err
	}
	result, err := h.svc.Rollback(ctx, org.ID, in.ID, in.Body.ToVersion, in.Body.RepoID, "user:"+id.Subject)
	if err != nil {
		return nil, instanceMutationError(err)
	}
	out := &deployOutput{}
	out.Body.Deploy = *result
	return out, nil
}

func (h *SemanticHandler) diff(ctx context.Context, in *diffInput) (*diffOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if err := h.authorizeInstance(ctx, org, id, in.ID, "resource_instances.read"); err != nil {
		return nil, err
	}
	result, err := h.svc.DiffPreview(ctx, org.ID, in.ID, in.ToVersion)
	if errors.Is(err, inventory.ErrInstanceNotFound) {
		return nil, huma.Error404NotFound("instance not found")
	}
	if errors.Is(err, catalog.ErrVersionNotFound) {
		return nil, huma.Error404NotFound("catalog item version not found")
	}
	if err != nil {
		return nil, err
	}
	out := &diffOutput{}
	out.Body.Diff = *result
	return out, nil
}

func (h *SemanticHandler) setGitConfig(ctx context.Context, in *gitConfigInput) (*struct{}, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.settings.write")
	if err != nil {
		return nil, err
	}
	for _, value := range []string{in.Body.Repo, in.Body.BaseBranch, in.Body.ScaffoldGitOrg, in.Body.UserTemplateFallback} {
		if httpserver.InvalidText(value) {
			return nil, huma.Error400BadRequest("git config contains invalid text")
		}
	}
	if in.Body.ClearGitHubApp && in.Body.GitHubApp != nil {
		return nil, huma.Error422UnprocessableEntity("clearGitHubApp and githubApp are mutually exclusive")
	}
	if err := h.legacyHelper.validateGitHubApp(in.Body.GitHubApp); err != nil {
		return nil, huma.Error422UnprocessableEntity(err.Error())
	}
	if fallback := in.Body.UserTemplateFallback; fallback != "" && fallback != "block" && fallback != "platform_app" {
		return nil, huma.Error422UnprocessableEntity(`userTemplateFallback must be "block" or "platform_app"`)
	}
	policy := types.CommitPolicy(in.Body.CommitPolicy)
	if policy == "" {
		policy = types.CommitPolicyDirect
	}
	branch := in.Body.BaseBranch
	if branch == "" {
		branch = "main"
	}
	err = h.svc.SetGitConfig(ctx, "user:"+id.Subject, &types.TenantGitConfig{
		OrgID: org.ID, Repo: in.Body.Repo, CommitPolicy: policy, BaseBranch: branch, ScaffoldGitOrg: in.Body.ScaffoldGitOrg,
		GitHubApp: in.Body.GitHubApp, ClearGitHubApp: in.Body.ClearGitHubApp, UserTemplateFallback: in.Body.UserTemplateFallback,
	})
	if errors.Is(err, ErrGitConfigRepoConflict) {
		return nil, huma.Error409Conflict(err.Error())
	}
	return nil, err
}

func (h *SemanticHandler) getGitConfig(ctx context.Context, in *gitConfigGetInput) (*gitConfigOutput, error) {
	org, _, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	config, err := h.svc.GetGitConfig(ctx, org.ID)
	if err != nil {
		return nil, err
	}
	if config == nil {
		return nil, huma.Error404NotFound("git config not set")
	}
	out := &gitConfigOutput{}
	out.Body.Config = *config
	if status, err := h.svc.GitProviderStatus(ctx, org.ID); err == nil {
		out.Body.Status = status
	}
	return out, nil
}
