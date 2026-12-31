package addons

import (
	"context"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/inventory"
	"github.com/7K-Inari/inari-server/internal/orgauth"
	"github.com/7K-Inari/inari-server/internal/types"
)

// SemanticHandler is the unregistered ModelV2 addon REST adapter.
type SemanticHandler struct {
	semantic   *SemanticService
	tenants    TenantTeamResolver
	authorizer authz.SemanticAuthorizer
	teams      TeamLister
	repos      RepoGetter
}

func NewSemanticHandler(svc *Service, tenants TenantTeamResolver, authorizer authz.SemanticAuthorizer, catalog SemanticCatalog, registrationOnly ...bool) (*SemanticHandler, error) {
	if len(registrationOnly) > 1 {
		return nil, errors.New("addons: invalid registration mode")
	}
	if len(registrationOnly) == 1 && registrationOnly[0] {
		return &SemanticHandler{}, nil
	}
	semantic, err := NewSemanticService(svc, authorizer, catalog)
	if err != nil {
		return nil, err
	}
	return &SemanticHandler{semantic: semantic, tenants: tenants, authorizer: authorizer}, nil
}

func (h *SemanticHandler) WithRepoWriteEnforcement(teams TeamLister, repos RepoGetter) *SemanticHandler {
	h.teams, h.repos = teams, repos
	return h
}

func (h *SemanticHandler) authorize(ctx context.Context, slug string) (*types.Organization, *authn.Identity, error) {
	return orgauth.AuthorizeSemantic(ctx, h.tenants, h.authorizer, slug, "organization.read")
}

func (h *SemanticHandler) subject(org *types.Organization, id *authn.Identity) authz.Subject {
	return authz.Subject{OrgID: authz.OrgID(org.ID), UserID: id.Subject}
}

func (h *SemanticHandler) settingsWrite(ctx context.Context, id *authn.Identity, orgID string) (bool, error) {
	request, err := orgauth.OrganizationCheckRequest(orgID, id.Subject, "organization.settings.write")
	if err != nil {
		return false, err
	}
	return h.authorizer.Check(ctx, request)
}

func (h *SemanticHandler) listFilterForCaller(ctx context.Context, id *authn.Identity, orgID string) ([]string, error) {
	privileged, err := h.settingsWrite(ctx, id, orgID)
	if err != nil {
		return nil, err
	}
	if privileged {
		return nil, nil
	}
	teams, err := h.tenants.ListTeams(ctx, orgID)
	if err != nil {
		return nil, err
	}
	return authn.CallerTeamIDs(id, teams), nil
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
	privileged, err := h.settingsWrite(ctx, id, orgID)
	if err != nil {
		return err
	}
	if privileged {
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

func (h *SemanticHandler) enforceAddonRepoWrite(ctx context.Context, id *authn.Identity, orgID, addonID string) error {
	row, err := h.semantic.svc.Get(ctx, orgID, addonID)
	if errors.Is(err, inventory.ErrAddonNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return h.enforceRepoWrite(ctx, id, orgID, row.RepoID)
}

func (h *SemanticHandler) RegisterRoutes(api huma.API) {
	huma.Register(api, huma.Operation{OperationID: "listClusterAddons", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/clusters/{cluster}/addons", Summary: "List discovered + managed addons for a cluster (team-filtered, with available versions)", Security: httpserver.SecurityRequirement()}, h.list)
	huma.Register(api, huma.Operation{OperationID: "adoptAddon", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/clusters/{cluster}/addons/{catalogItem}/adopt", Summary: "Adopt a (discovered or declared) addon into GitOps management", Security: httpserver.SecurityRequirement()}, h.adopt)
	huma.Register(api, huma.Operation{OperationID: "adoptSourceAddon", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/clusters/{cluster}/addons/{source}/{name}/adopt", Summary: "Adopt a source-qualified catalog package into GitOps management", Security: httpserver.SecurityRequirement()}, h.adoptSource)
	huma.Register(api, huma.Operation{OperationID: "updateAddon", Method: http.MethodPatch, Path: "/api/v1/tenants/{org}/addons/{id}", Summary: "Update a managed addon's chart version and/or values (commit per repo policy)", Security: httpserver.SecurityRequirement()}, h.update)
	huma.Register(api, huma.Operation{OperationID: "enableAddonPrune", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/addons/{id}/enable-prune", Summary: "Explicitly enable prune on an adopted addon (audit-logged, one-directional)", Security: httpserver.SecurityRequirement()}, h.enablePrune)
	huma.Register(api, huma.Operation{OperationID: "deleteAddon", Method: http.MethodDelete, Path: "/api/v1/tenants/{org}/addons/{id}", Summary: "Orphan an addon: stop managing it (row removed; git files and the ArgoCD app keep running)", Security: httpserver.SecurityRequirement()}, h.delete)
}

type semanticAddonListInput struct {
	Org     string `path:"org"`
	Cluster string `path:"cluster"`
	Limit   int    `query:"limit" minimum:"1" maximum:"100" default:"50"`
	Cursor  string `query:"cursor" maxLength:"2048"`
}

type semanticAddonListOutput struct {
	Body struct {
		Addons     []AddonView `json:"addons"`
		NextCursor string      `json:"nextCursor,omitempty"`
	}
}

func (h *SemanticHandler) list(ctx context.Context, in *semanticAddonListInput) (*semanticAddonListOutput, error) {
	org, id, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	subject := h.subject(org, id)
	if err := h.semantic.CheckCluster(ctx, subject, org.ID, in.Cluster, "clusters.clusters.read"); err != nil {
		return nil, huma.Error404NotFound("cluster not found")
	}
	filter, err := h.listFilterForCaller(ctx, id, org.ID)
	if err != nil {
		return nil, err
	}
	page, err := h.semantic.List(ctx, subject, org.ID, SemanticListOptions{ClusterID: in.Cluster, TeamIDs: filter, Limit: in.Limit, Cursor: in.Cursor})
	if errors.Is(err, errSemanticAddonCursor) {
		return nil, huma.Error400BadRequest("cursor is invalid or does not match the addon query")
	}
	if err != nil {
		return nil, addonError(err)
	}
	out := &semanticAddonListOutput{}
	out.Body.Addons, out.Body.NextCursor = page.Addons, page.NextCursor
	return out, nil
}

func (h *SemanticHandler) adopt(ctx context.Context, in *adoptInput) (*adoptOutput, error) {
	org, id, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	subject := h.subject(org, id)
	if err := h.semantic.CheckCluster(ctx, subject, org.ID, in.Cluster, "addons.addons.adopt"); err != nil {
		return nil, huma.Error403Forbidden("insufficient permissions")
	}
	if err := h.enforceRepoWrite(ctx, id, org.ID, in.Body.RepoID); err != nil {
		return nil, err
	}
	if err := h.semantic.catalog.EnsureUsable(ctx, subject, org.ID, in.Cluster, in.CatalogItem); err != nil {
		return nil, addonError(err)
	}
	result, err := h.semantic.svc.Adopt(ctx, org.ID, in.Cluster, in.CatalogItem, AdoptInput{
		RepoID: in.Body.RepoID, Version: in.Body.Version, Values: in.Body.Values, DeployMode: types.AddonDeployMode(in.Body.DeployMode),
		ClusterSelector: in.Body.ClusterSelector, Namespace: in.Body.Namespace,
	}, "user:"+id.Subject)
	if err != nil {
		return nil, addonError(err)
	}
	out := &adoptOutput{}
	out.Body.Addon, out.Body.CommitSHA, out.Body.PRURL = result.Addon, result.CommitSHA, result.PRURL
	return out, nil
}

func (h *SemanticHandler) adoptSource(ctx context.Context, in *sourceAdoptInput) (*adoptOutput, error) {
	return h.adopt(ctx, &adoptInput{Org: in.Org, Cluster: in.Cluster, CatalogItem: in.Source + "/" + in.Name, Body: in.Body})
}

func (h *SemanticHandler) update(ctx context.Context, in *updateAddonInput) (*adoptOutput, error) {
	org, id, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	if in.Body.ChartVersion == nil && in.Body.Values == nil {
		return nil, huma.Error422UnprocessableEntity("chartVersion and/or values required")
	}
	if _, err := h.semantic.CheckAddon(ctx, h.subject(org, id), org.ID, in.ID, "addons.addons.manage"); err != nil {
		return nil, addonError(err)
	}
	if err := h.enforceAddonRepoWrite(ctx, id, org.ID, in.ID); err != nil {
		return nil, err
	}
	result, err := h.semantic.svc.Update(ctx, org.ID, in.ID, UpdateInput{ChartVersion: in.Body.ChartVersion, Values: in.Body.Values}, "user:"+id.Subject)
	if err != nil {
		return nil, addonError(err)
	}
	out := &adoptOutput{}
	out.Body.Addon, out.Body.CommitSHA, out.Body.PRURL = result.Addon, result.CommitSHA, result.PRURL
	return out, nil
}

func (h *SemanticHandler) delete(ctx context.Context, in *deleteAddonInput) (*struct{}, error) {
	org, id, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	if _, err := h.semantic.CheckAddon(ctx, h.subject(org, id), org.ID, in.ID, "addons.addons.manage"); err != nil {
		return nil, addonError(err)
	}
	if err := h.enforceAddonRepoWrite(ctx, id, org.ID, in.ID); err != nil {
		return nil, err
	}
	if err := h.semantic.svc.Delete(ctx, org.ID, in.ID, "user:"+id.Subject); err != nil {
		return nil, addonError(err)
	}
	return nil, nil
}

func (h *SemanticHandler) enablePrune(ctx context.Context, in *enablePruneInput) (*adoptOutput, error) {
	org, id, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	if _, err := h.semantic.CheckAddon(ctx, h.subject(org, id), org.ID, in.ID, "addons.addons.manage"); err != nil {
		return nil, addonError(err)
	}
	if err := h.enforceAddonRepoWrite(ctx, id, org.ID, in.ID); err != nil {
		return nil, err
	}
	result, err := h.semantic.svc.EnablePrune(ctx, org.ID, in.ID, "user:"+id.Subject)
	if err != nil {
		return nil, addonError(err)
	}
	out := &adoptOutput{}
	out.Body.Addon, out.Body.CommitSHA, out.Body.PRURL = result.Addon, result.CommitSHA, result.PRURL
	return out, nil
}
