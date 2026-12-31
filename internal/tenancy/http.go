// HTTP handlers for the tenancy module.
package tenancy

import (
	"context"
	"errors"
	"net/http"
	"time"
	"unicode"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/config"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/types"
)

// TenantProvisioningScope is required together with an explicitly configured
// service-account identity; it never replaces the org_creator check.
const TenantProvisioningScope = "provisioning"

type tenancyOrganizationAccess interface {
	Read(ctx context.Context, slug string) (*types.Organization, *authn.Identity, error)
	Admin(ctx context.Context, slug string) (*types.Organization, *authn.Identity, error)
	WriteSettings(ctx context.Context, slug string) (*types.Organization, *authn.Identity, error)
	ManageMembers(ctx context.Context, slug string) (*types.Organization, *authn.Identity, error)
	ManageTeams(ctx context.Context, slug string) (*types.Organization, *authn.Identity, error)
	ManageIdentity(ctx context.Context, slug string) (*types.Organization, *authn.Identity, error)
	List(ctx context.Context, id *authn.Identity) ([]types.Organization, error)
}

// Handler exposes the tenancy REST surface.
type Handler struct {
	svc         *Service
	authz       authz.Authorizer
	access      tenancyOrganizationAccess
	legacyRoles bool
	scopes      []config.ServiceScopes
	// tenantProvisioningIdentities maps an allowed OAuth client ID (azp) to
	// its exact Keycloak service-account subject.
	tenantProvisioningIdentities map[string]string
}

func NewHandler(svc *Service, az authz.Authorizer) *Handler {
	h := &Handler{svc: svc, authz: az, legacyRoles: true}
	h.access = &legacyTenancyAccess{svc: svc, authz: az}
	return h
}

func (h *Handler) WithTenantProvisioningIdentities(identities map[string]string) *Handler {
	h.tenantProvisioningIdentities = identities
	return h
}

// RegisterRoutes mounts the tenancy API on the huma API instance.
func (h *Handler) RegisterRoutes(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID: "createTenant",
		Method:      http.MethodPost,
		Path:        "/api/v1/tenants",
		Summary:     "Create a tenant (Keycloak Organization + default teams)",
		Security:    httpserver.SecurityRequirement(),
		Errors:      []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusConflict},
	}, h.createTenant)

	huma.Register(api, huma.Operation{
		OperationID: "listTenants",
		Method:      http.MethodGet,
		Path:        "/api/v1/tenants",
		Summary:     "List tenants visible to the caller (tenant switcher)",
		Security:    httpserver.SecurityRequirement(),
	}, h.listTenants)

	huma.Register(api, huma.Operation{
		OperationID: "getTenant",
		Method:      http.MethodGet,
		Path:        "/api/v1/tenants/{org}",
		Summary:     "Get a tenant by slug",
		Security:    httpserver.SecurityRequirement(),
	}, h.getTenant)

	huma.Register(api, huma.Operation{
		OperationID: "updateTenant",
		Method:      http.MethodPatch,
		Path:        "/api/v1/tenants/{org}",
		Summary:     "Update the tenant profile (org admin only)",
		Security:    httpserver.SecurityRequirement(),
		Errors:      []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict},
	}, h.updateTenant)

	huma.Register(api, huma.Operation{
		OperationID:   "deleteTenant",
		Method:        http.MethodDelete,
		Path:          "/api/v1/tenants/{org}",
		Summary:       "Decommission a tenant (org admin only; approval-gated, asynchronous)",
		DefaultStatus: http.StatusAccepted,
		Security:      httpserver.SecurityRequirement(),
	}, h.deleteTenant)

	huma.Register(api, huma.Operation{
		OperationID: "tenantDeletionDependencies",
		Method:      http.MethodGet,
		Path:        "/api/v1/tenants/{org}/deletion/dependencies",
		Summary:     "Dry-run: list resources blocking tenant deletion (org admin only)",
		Security:    httpserver.SecurityRequirement(),
	}, h.deletionDependencies)

	huma.Register(api, huma.Operation{
		OperationID:   "retryTenantDeletion",
		Method:        http.MethodPost,
		Path:          "/api/v1/tenants/{org}/deletion:retry",
		Summary:       "Retry a failed tenant deletion (org admin only)",
		DefaultStatus: http.StatusAccepted,
		Security:      httpserver.SecurityRequirement(),
	}, h.retryDeletion)

	huma.Register(api, huma.Operation{
		OperationID: "listTeams",
		Method:      http.MethodGet,
		Path:        "/api/v1/tenants/{org}/teams",
		Summary:     "List teams of a tenant",
		Security:    httpserver.SecurityRequirement(),
	}, h.listTeams)

	huma.Register(api, huma.Operation{
		OperationID: "createTeam",
		Method:      http.MethodPost,
		Path:        "/api/v1/tenants/{org}/teams",
		Summary:     "Create a pure organization team (org admin only)",
		Security:    httpserver.SecurityRequirement(),
	}, h.createTeam)

	huma.Register(api, huma.Operation{
		OperationID: "updateTeam",
		Method:      http.MethodPut,
		Path:        "/api/v1/tenants/{org}/teams/{team}",
		Summary:     "Update a team's display name (org admin only; name and Keycloak group path are immutable, default teams are protected — ADR-0007)",
		Security:    httpserver.SecurityRequirement(),
	}, h.updateTeam)

	huma.Register(api, huma.Operation{
		OperationID: "deleteTeam",
		Method:      http.MethodDelete,
		Path:        "/api/v1/tenants/{org}/teams/{team}",
		Summary:     "Delete a team (org admin only; default teams are protected)",
		Security:    httpserver.SecurityRequirement(),
	}, h.deleteTeam)

	huma.Register(api, huma.Operation{
		OperationID: "listOrgMembers",
		Method:      http.MethodGet,
		Path:        "/api/v1/tenants/{org}/members",
		Summary:     "Pure organization membership and teams",
		Security:    httpserver.SecurityRequirement(),
	}, h.listOrgMembers)

	huma.Register(api, huma.Operation{
		OperationID: "inviteOrganizationMember",
		Method:      http.MethodPut,
		Path:        "/api/v1/tenants/{org}/members/{subject}",
		Summary:     "Invite an organization member and optionally add teams",
		Security:    httpserver.SecurityRequirement(),
	}, h.putMember)

	huma.Register(api, huma.Operation{
		OperationID: "removeOrgMember",
		Method:      http.MethodDelete,
		Path:        "/api/v1/tenants/{org}/members/{subject}",
		Summary:     "Remove a user from the organization (org admin only)",
		Security:    httpserver.SecurityRequirement(),
	}, h.removeOrgMember)

	huma.Register(api, huma.Operation{
		OperationID: "listMembers",
		Method:      http.MethodGet,
		Path:        "/api/v1/tenants/{org}/teams/{team}/members",
		Summary:     "List members of a team",
		Security:    httpserver.SecurityRequirement(),
	}, h.listMembers)

	huma.Register(api, huma.Operation{
		OperationID: "addMember",
		Method:      http.MethodPost,
		Path:        "/api/v1/tenants/{org}/teams/{team}/members",
		Summary:     "Add a user to a team (platform-engineer/admin only)",
		Security:    httpserver.SecurityRequirement(),
	}, h.addMember)

	huma.Register(api, huma.Operation{
		OperationID: "removeMember",
		Method:      http.MethodDelete,
		Path:        "/api/v1/tenants/{org}/teams/{team}/members/{subject}",
		Summary:     "Remove a user from a team (platform-engineer/admin only)",
		Security:    httpserver.SecurityRequirement(),
	}, h.removeMember)

	h.registerIdentityRoutes(api)
	if h.legacyRoles {
		h.registerRoleRoutes(api)
	}
	h.registerBrokerRoutes(api)
}

func hasControlCharacter(value string) bool {
	for _, r := range value {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

type createTenantInput struct {
	Body struct {
		Slug        string `json:"slug" minLength:"2" maxLength:"63" pattern:"^[a-z0-9][a-z0-9-]*$" doc:"URL-safe tenant slug"`
		DisplayName string `json:"displayName" minLength:"1" maxLength:"200"`
	}
}

// TeamView is the public pure team contract. Legacy V1 role fields remain in
// internal compatibility models until their consumers are retired.
type TeamView struct {
	ID                string    `json:"id"`
	OrgID             string    `json:"orgId"`
	Name              string    `json:"name"`
	DisplayName       string    `json:"displayName"`
	KeycloakGroupPath string    `json:"keycloakGroupPath"`
	CreatedAt         time.Time `json:"createdAt"`
}

func pureTeamView(team types.Team) TeamView {
	return TeamView{ID: team.ID, OrgID: team.OrgID, Name: team.Name, DisplayName: team.DisplayName, KeycloakGroupPath: team.KeycloakGroupPath, CreatedAt: team.CreatedAt}
}

func pureTeamViews(teams []types.Team) []TeamView {
	out := make([]TeamView, 0, len(teams))
	for _, team := range teams {
		out = append(out, pureTeamView(team))
	}
	return out
}

type tenantOutput struct {
	Body struct {
		Organization types.Organization    `json:"organization"`
		Teams        []TeamView            `json:"teams"`
		Deletion     *types.TenantDeletion `json:"deletion,omitempty"`
	}
}

func (h *Handler) createTenant(ctx context.Context, in *createTenantInput) (*tenantOutput, error) {
	if hasControlCharacter(in.Body.DisplayName) {
		return nil, huma.Error400BadRequest("displayName must not contain control characters")
	}
	id := identity(ctx)
	if id == nil {
		return nil, huma.Error401Unauthorized("unauthenticated")
	}
	provisioner := false
	if expectedSubject, configured := h.tenantProvisioningIdentities[id.AuthorizedParty]; configured {
		if expectedSubject == "" || id.Subject != expectedSubject || !id.HasScope(TenantProvisioningScope) {
			return nil, huma.Error403Forbidden("invalid tenant provisioning service identity or scope")
		}
		provisioner = true
	}
	// Both interactive and service callers require the platform org_creator
	// relationship. The provisioning scope only selects actor-free behavior.
	ok, err := h.authz.Check(ctx, authz.UserObject(id.Subject), authz.RelationOrgCreator, authz.ObjectPlatform)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, huma.Error403Forbidden("organization creation requires the platform org_creator permission")
	}
	var org *types.Organization
	var teams []types.Team
	if provisioner {
		org, teams, err = h.svc.ProvisionTenant(ctx, id.Subject, in.Body.Slug, in.Body.DisplayName)
	} else {
		org, teams, err = h.svc.CreateTenant(ctx, id.Subject, in.Body.Slug, in.Body.DisplayName)
	}
	if errors.Is(err, ErrSlugTaken) {
		return nil, huma.Error409Conflict("tenant slug already exists")
	}
	if err != nil {
		return nil, err
	}
	out := &tenantOutput{}
	out.Body.Organization = *org
	out.Body.Teams = pureTeamViews(teams)
	return out, nil
}

type listTenantsOutput struct {
	Body struct {
		Tenants []types.Organization `json:"tenants"`
	}
}

func (h *Handler) listTenants(ctx context.Context, _ *struct{}) (*listTenantsOutput, error) {
	id := identity(ctx)
	if id == nil {
		return nil, huma.Error401Unauthorized("unauthenticated")
	}
	all, err := h.access.List(ctx, id)
	if err != nil {
		return nil, err
	}
	out := &listTenantsOutput{}
	out.Body.Tenants = all
	return out, nil
}

type orgPathInput struct {
	Org string `path:"org" doc:"Tenant slug"`
}

func (h *Handler) getTenant(ctx context.Context, in *orgPathInput) (*tenantOutput, error) {
	org, _, err := h.access.Read(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	teams, err := h.svc.ListTeams(ctx, org.ID)
	if err != nil {
		return nil, err
	}
	out := &tenantOutput{}
	out.Body.Organization = *org
	out.Body.Teams = pureTeamViews(teams)
	if org.Status == types.OrgStatusDeleting {
		if del, derr := h.svc.GetDeletion(ctx, in.Org); derr == nil {
			out.Body.Deletion = del
		}
	}
	return out, nil
}

type deleteTenantInput struct {
	Org  string `path:"org" doc:"Tenant slug"`
	Body struct {
		Force  bool   `json:"force,omitempty" doc:"Revoke non-terminal clusters and delete despite dependencies"`
		Reason string `json:"reason,omitempty" maxLength:"500"`
	}
}

type deleteTenantOutput struct {
	Body struct {
		ApprovalID string `json:"approvalId"`
		Status     string `json:"status"`
	}
}

func (h *Handler) deleteTenant(ctx context.Context, in *deleteTenantInput) (*deleteTenantOutput, error) {
	if _, _, err := h.access.Admin(ctx, in.Org); err != nil {
		// Platform org_creators may force-decommission a tenant whose admin
		// chain is broken (e.g. orgs created before the org-admin bootstrap
		// fix, where no org-admin exists at all).
		if perr := h.authorizePlatform(ctx); perr != nil {
			return nil, err
		}
	}
	id := identity(ctx)
	approvalID, err := h.svc.DeleteTenant(ctx, id.Subject, in.Org, in.Body.Force, in.Body.Reason)
	var depErr *DependencyError
	switch {
	case errors.As(err, &depErr):
		return nil, huma.Error409Conflict("tenant has blocking dependencies; re-issue with force or remove them first",
			&huma.ErrorDetail{Message: "blocking dependencies", Location: "body.force", Value: depErr.Blockers})
	case errors.Is(err, ErrOrgNotFound):
		return nil, huma.Error404NotFound("organization not found")
	case err != nil:
		return nil, err
	}
	out := &deleteTenantOutput{}
	out.Body.ApprovalID = approvalID
	out.Body.Status = types.OrgStatusDeleting
	return out, nil
}

type deletionDependenciesOutput struct {
	Body struct {
		Blockers []Dependency `json:"blockers"`
	}
}

func (h *Handler) deletionDependencies(ctx context.Context, in *orgPathInput) (*deletionDependenciesOutput, error) {
	if _, _, err := h.access.Admin(ctx, in.Org); err != nil {
		return nil, err
	}
	blockers, err := h.svc.DeletionDependencies(ctx, in.Org)
	if errors.Is(err, ErrOrgNotFound) {
		return nil, huma.Error404NotFound("organization not found")
	}
	if err != nil {
		return nil, err
	}
	out := &deletionDependenciesOutput{}
	out.Body.Blockers = blockers
	return out, nil
}

type retryDeletionOutput struct {
	Body struct {
		Deletion *types.TenantDeletion `json:"deletion"`
	}
}

// authorizePlatform checks the caller holds org_creator on platform:inari
// (platform-admin, synced from the Keycloak platform-admins group). Used as
// a fallback for routes that act on frozen/deleting orgs whose FGA tuples
// have already been swept.
func (h *Handler) authorizePlatform(ctx context.Context) error {
	id := identity(ctx)
	if id == nil {
		return huma.Error401Unauthorized("unauthenticated")
	}
	ok, err := h.authz.Check(ctx, authz.UserObject(id.Subject), authz.RelationOrgCreator, authz.ObjectPlatform)
	if err != nil {
		return err
	}
	if !ok {
		return huma.Error403Forbidden("insufficient permissions")
	}
	return nil
}

func (h *Handler) retryDeletion(ctx context.Context, in *orgPathInput) (*retryDeletionOutput, error) {
	if _, _, err := h.access.Admin(ctx, in.Org); err != nil {
		// A frozen org's tuples are already swept, so the original org-admin
		// can no longer pass the org check; platform org_creators may retry.
		if perr := h.authorizePlatform(ctx); perr != nil {
			return nil, err
		}
	}
	del, err := h.svc.RetryDeletion(ctx, in.Org)
	switch {
	case errors.Is(err, ErrOrgNotFound):
		return nil, huma.Error404NotFound("organization not found")
	case errors.Is(err, ErrDeletionNotFound):
		return nil, huma.Error404NotFound("no tenant deletion in progress")
	case err != nil:
		return nil, err
	}
	out := &retryDeletionOutput{}
	out.Body.Deletion = del
	return out, nil
}

type listTeamsOutput struct {
	Body struct {
		Teams []TeamView `json:"teams"`
	}
}

func (h *Handler) listTeams(ctx context.Context, in *orgPathInput) (*listTeamsOutput, error) {
	org, _, err := h.access.Read(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	teams, err := h.svc.ListTeams(ctx, org.ID)
	if err != nil {
		return nil, err
	}
	out := &listTeamsOutput{}
	out.Body.Teams = pureTeamViews(teams)
	return out, nil
}

type teamPathInput struct {
	Org  string `path:"org" doc:"Tenant slug"`
	Team string `path:"team" doc:"Team name"`
}

type listMembersInput struct {
	Org  string `path:"org" doc:"Tenant slug"`
	Team string `path:"team" doc:"Team name"`
	Q    string `query:"q" maxLength:"200" doc:"Case-insensitive email substring filter"`
}

type listMembersOutput struct {
	Body struct {
		Members []MemberView `json:"members"`
	}
}

func (h *Handler) listMembers(ctx context.Context, in *listMembersInput) (*listMembersOutput, error) {
	org, _, err := h.access.Read(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	team, err := h.svc.store.GetTeamByName(ctx, h.svc.db.Pool, org.ID, in.Team)
	if errors.Is(err, ErrTeamNotFound) {
		return nil, huma.Error404NotFound("team not found")
	}
	if err != nil {
		return nil, err
	}
	members, err := h.svc.ListMembers(ctx, org.ID, team.ID, in.Q)
	if err != nil {
		return nil, err
	}
	out := &listMembersOutput{}
	out.Body.Members = members
	return out, nil
}

type addMemberInput struct {
	Org  string `path:"org"`
	Team string `path:"team"`
	Body struct {
		Subject string `json:"subject" minLength:"1" doc:"Keycloak user id"`
	}
}

func (h *Handler) addMember(ctx context.Context, in *addMemberInput) (*struct{}, error) {
	org, _, err := h.access.ManageMembers(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	if err := ensureOrgActive(org); err != nil {
		return nil, err
	}
	id := identity(ctx)
	err = h.svc.AddMember(ctx, id.Subject, in.Org, in.Team, in.Body.Subject)
	switch {
	case errors.Is(err, ErrUserNotFound):
		return nil, huma.Error404NotFound("user not found")
	case errors.Is(err, ErrTeamNotFound):
		return nil, huma.Error404NotFound("team not found")
	case errors.Is(err, ErrOrgNotFound):
		return nil, huma.Error404NotFound("organization not found")
	case err != nil:
		return nil, err
	}
	return nil, nil
}

type removeMemberInput struct {
	Org     string `path:"org"`
	Team    string `path:"team"`
	Subject string `path:"subject"`
}

func (h *Handler) removeMember(ctx context.Context, in *removeMemberInput) (*struct{}, error) {
	org, _, err := h.access.ManageMembers(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	if err := ensureOrgActive(org); err != nil {
		return nil, err
	}
	id := identity(ctx)
	err = h.svc.RemoveMember(ctx, id.Subject, in.Org, in.Team, in.Subject)
	switch {
	case errors.Is(err, iam.ErrLastEffectiveAdmin):
		return nil, huma.Error409Conflict("at least one active organization member must retain organization and IAM administration")
	case errors.Is(err, ErrAdminGuardrail):
		return nil, huma.Error409Conflict("at least one active organization member must retain the legacy V1 administrator permission")
	case errors.Is(err, ErrTeamNotFound):
		return nil, huma.Error404NotFound("team not found")
	case errors.Is(err, ErrOrgNotFound):
		return nil, huma.Error404NotFound("organization not found")
	case err != nil:
		return nil, err
	}
	return nil, nil
}

type updateTenantInput struct {
	Org  string `path:"org" doc:"Tenant slug"`
	Body struct {
		DisplayName string `json:"displayName" minLength:"1" maxLength:"200"`
	}
}

func (h *Handler) updateTenant(ctx context.Context, in *updateTenantInput) (*tenantOutput, error) {
	if hasControlCharacter(in.Body.DisplayName) {
		return nil, huma.Error400BadRequest("displayName must not contain control characters")
	}
	org, _, err := h.access.WriteSettings(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	if err := ensureOrgActive(org); err != nil {
		return nil, err
	}
	id := identity(ctx)
	updated, err := h.svc.UpdateTenantProfile(ctx, id.Subject, in.Org, in.Body.DisplayName)
	if err != nil {
		return nil, err
	}
	out := &tenantOutput{}
	out.Body.Organization = *updated
	teams, err := h.svc.ListTeams(ctx, org.ID)
	if err != nil {
		return nil, err
	}
	out.Body.Teams = pureTeamViews(teams)
	return out, nil
}

type createTeamInput struct {
	Org  string `path:"org" doc:"Tenant slug"`
	Body struct {
		Name string `json:"name" minLength:"1" maxLength:"63" pattern:"^[a-z0-9][a-z0-9-]*$" doc:"URL-safe team name"`
	}
}

type teamOutput struct {
	Body struct {
		Team TeamView `json:"team"`
	}
}

func (h *Handler) createTeam(ctx context.Context, in *createTeamInput) (*teamOutput, error) {
	org, _, err := h.access.ManageTeams(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	if err := ensureOrgActive(org); err != nil {
		return nil, err
	}
	id := identity(ctx)
	team, err := h.svc.CreatePureTeam(ctx, id.Subject, in.Org, in.Body.Name)
	switch {
	case errors.Is(err, ErrTeamNameTaken):
		return nil, huma.Error409Conflict("team name already exists in tenant")
	case errors.Is(err, ErrRoleNotFound):
		return nil, huma.Error400BadRequest("role not found")
	case errors.Is(err, ErrOrgNotFound):
		return nil, huma.Error404NotFound("organization not found")
	case err != nil:
		return nil, err
	}
	out := &teamOutput{}
	out.Body.Team = pureTeamView(*team)
	return out, nil
}

type updateTeamInput struct {
	Org  string `path:"org" doc:"Tenant slug"`
	Team string `path:"team" doc:"Team name"`
	Body struct {
		DisplayName string `json:"displayName" maxLength:"200" doc:"Human-friendly display name (name and Keycloak group path stay immutable)"`
	}
}

func (h *Handler) updateTeam(ctx context.Context, in *updateTeamInput) (*teamOutput, error) {
	org, _, err := h.access.ManageTeams(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	if err := ensureOrgActive(org); err != nil {
		return nil, err
	}
	id := identity(ctx)
	team, err := h.svc.UpdateTeam(ctx, id.Subject, in.Org, in.Team, in.Body.DisplayName)
	switch {
	case errors.Is(err, ErrDefaultTeam):
		return nil, huma.Error409Conflict("default teams cannot be modified")
	case errors.Is(err, ErrTeamNotFound):
		return nil, huma.Error404NotFound("team not found")
	case errors.Is(err, ErrOrgNotFound):
		return nil, huma.Error404NotFound("organization not found")
	case err != nil:
		return nil, err
	}
	out := &teamOutput{}
	out.Body.Team = pureTeamView(*team)
	return out, nil
}

func (h *Handler) deleteTeam(ctx context.Context, in *teamPathInput) (*struct{}, error) {
	org, _, err := h.access.ManageTeams(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	if err := ensureOrgActive(org); err != nil {
		return nil, err
	}
	id := identity(ctx)
	err = h.svc.DeleteTeam(ctx, id.Subject, in.Org, in.Team)
	switch {
	case errors.Is(err, iam.ErrTeamActiveReferences):
		return nil, huma.Error409Conflict("team has active RoleBindings or confirmed ClusterAccessGrants")
	case errors.Is(err, iam.ErrLastEffectiveAdmin):
		return nil, huma.Error409Conflict("at least one active organization member must retain organization and IAM administration")
	case errors.Is(err, ErrDefaultTeam):
		return nil, huma.Error409Conflict("default teams cannot be deleted")
	case errors.Is(err, ErrAdminGuardrail):
		return nil, huma.Error409Conflict("at least one team must retain the tenant.admin permission")
	case errors.Is(err, ErrMembersTeamInUse):
		return nil, huma.Error409Conflict("members team is required by the brokered identity provider")
	case errors.Is(err, ErrTeamNotFound):
		return nil, huma.Error404NotFound("team not found")
	case errors.Is(err, ErrOrgNotFound):
		return nil, huma.Error404NotFound("organization not found")
	case err != nil:
		return nil, err
	}
	return nil, nil
}

type listOrgMembersInput struct {
	Org string `path:"org" doc:"Tenant slug"`
	Q   string `query:"q" maxLength:"200" doc:"Case-insensitive email substring filter"`
}

type listOrgMembersOutput struct {
	Body struct {
		Members []OrgMemberView `json:"members"`
	}
}

func (h *Handler) listOrgMembers(ctx context.Context, in *listOrgMembersInput) (*listOrgMembersOutput, error) {
	org, _, err := h.access.Read(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	members, err := h.svc.ListOrgMembers(ctx, org.ID, in.Q)
	if err != nil {
		return nil, err
	}
	out := &listOrgMembersOutput{}
	out.Body.Members = members
	return out, nil
}

type putMemberInput struct {
	Org     string `path:"org"`
	Subject string `path:"subject"`
	Body    struct {
		Teams []string `json:"teams,omitempty" doc:"Optional active teams to add without replacing existing memberships"`
	}
}

func (h *Handler) putMember(ctx context.Context, in *putMemberInput) (*struct{}, error) {
	org, _, err := h.access.ManageMembers(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	if err := ensureOrgActive(org); err != nil {
		return nil, err
	}
	id := identity(ctx)
	err = h.svc.InviteMember(ctx, id.Subject, in.Org, in.Subject, in.Body.Teams)
	switch {
	case errors.Is(err, ErrTeamNotFound):
		return nil, huma.Error404NotFound("team not found")
	case errors.Is(err, ErrUserNotFound):
		return nil, huma.Error404NotFound("user not found")
	case errors.Is(err, ErrOrgNotFound):
		return nil, huma.Error404NotFound("organization not found")
	case err != nil:
		return nil, err
	}
	return nil, nil
}

type removeOrgMemberInput struct {
	Org     string `path:"org"`
	Subject string `path:"subject"`
}

func (h *Handler) removeOrgMember(ctx context.Context, in *removeOrgMemberInput) (*struct{}, error) {
	org, _, err := h.access.ManageMembers(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	if err := ensureOrgActive(org); err != nil {
		return nil, err
	}
	id := identity(ctx)
	err = h.svc.RemoveOrgMember(ctx, id.Subject, in.Org, in.Subject)
	switch {
	case errors.Is(err, iam.ErrLastEffectiveAdmin):
		return nil, huma.Error409Conflict("at least one active organization member must retain organization and IAM administration")
	case errors.Is(err, ErrAdminGuardrail):
		return nil, huma.Error409Conflict("at least one active organization member must retain the legacy V1 administrator permission")
	case errors.Is(err, ErrOrgNotFound):
		return nil, huma.Error404NotFound("organization not found")
	case err != nil:
		return nil, err
	}
	return nil, nil
}

// ensureOrgActive rejects mutations on a tenant being deleted (ADR-0006) so
// a half-deleted org cannot accept new writes.
func ensureOrgActive(org *types.Organization) error {
	if org.Status != types.OrgStatusActive {
		return huma.Error409Conflict("tenant is being deleted and no longer accepts changes")
	}
	return nil
}

// authorizeOrg retains the legacy V1 role-route PEP. Semantic construction does
// not register those routes and uses tenancyOrganizationAccess everywhere else.
func (h *Handler) authorizeOrg(ctx context.Context, slug, relation string) (*types.Organization, error) {
	org, _, err := authorizeLegacyOrganization(ctx, h.svc, h.authz, slug, relation)
	return org, err
}

type legacyTenancyAccess struct {
	svc   *Service
	authz authz.Authorizer
}

func authorizeLegacyOrganization(ctx context.Context, svc *Service, az authz.Authorizer, slug, relation string) (*types.Organization, *authn.Identity, error) {
	id := identity(ctx)
	if id == nil {
		return nil, nil, huma.Error401Unauthorized("unauthenticated")
	}
	if !id.MemberOf(slug) {
		return nil, nil, huma.Error403Forbidden("not a member of this organization")
	}
	org, err := svc.GetTenant(ctx, slug)
	if errors.Is(err, ErrOrgNotFound) {
		return nil, nil, huma.Error404NotFound("organization not found")
	}
	if err != nil {
		return nil, nil, err
	}
	ok, err := az.Check(ctx, authz.UserObject(id.Subject), relation, authz.OrgObject(org.ID))
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		return nil, nil, huma.Error403Forbidden("insufficient permissions")
	}
	return org, id, nil
}

func (a *legacyTenancyAccess) Read(ctx context.Context, slug string) (*types.Organization, *authn.Identity, error) {
	return authorizeLegacyOrganization(ctx, a.svc, a.authz, slug, authz.RelationTenantRead)
}
func (a *legacyTenancyAccess) Admin(ctx context.Context, slug string) (*types.Organization, *authn.Identity, error) {
	return authorizeLegacyOrganization(ctx, a.svc, a.authz, slug, authz.RelationTenantAdmin)
}
func (a *legacyTenancyAccess) WriteSettings(ctx context.Context, slug string) (*types.Organization, *authn.Identity, error) {
	return authorizeLegacyOrganization(ctx, a.svc, a.authz, slug, authz.RelationTenantSettingsWrite)
}
func (a *legacyTenancyAccess) ManageMembers(ctx context.Context, slug string) (*types.Organization, *authn.Identity, error) {
	return authorizeLegacyOrganization(ctx, a.svc, a.authz, slug, authz.RelationTenantMembersManage)
}
func (a *legacyTenancyAccess) ManageTeams(ctx context.Context, slug string) (*types.Organization, *authn.Identity, error) {
	return authorizeLegacyOrganization(ctx, a.svc, a.authz, slug, authz.RelationTenantTeamsManage)
}
func (a *legacyTenancyAccess) ManageIdentity(ctx context.Context, slug string) (*types.Organization, *authn.Identity, error) {
	return authorizeLegacyOrganization(ctx, a.svc, a.authz, slug, authz.RelationTenantIdentityManage)
}

func (a *legacyTenancyAccess) List(ctx context.Context, id *authn.Identity) ([]types.Organization, error) {
	if id == nil {
		return nil, huma.Error401Unauthorized("unauthenticated")
	}
	allowed, err := a.authz.ListObjects(ctx, authz.UserObject(id.Subject), authz.RelationTenantRead, authz.TypeOrganization)
	if err != nil {
		return nil, err
	}
	allowedSet := map[string]bool{}
	for _, object := range allowed {
		allowedSet[object] = true
	}
	all, err := a.svc.ListTenants(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]types.Organization, 0, len(all))
	for _, org := range all {
		if id.MemberOf(org.Slug) && allowedSet[authz.OrgObject(org.ID)] {
			out = append(out, org)
		}
	}
	return out, nil
}

func identity(ctx context.Context) *authn.Identity {
	return httpserver.IdentityFromContext(ctx)
}
