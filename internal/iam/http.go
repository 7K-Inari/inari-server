package iam

import (
	"context"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/types"
)

// Application is the transport-facing IAM application contract.
type Application interface {
	Plan(context.Context, Actor, PlanRequest) (Plan, error)
	Apply(context.Context, Actor, Plan, string) (ApplyOutcome, error)
	Simulate(context.Context, Actor, SimulationRequest) (Explanation, error)
	EffectiveAccess(context.Context, Actor, EffectiveRequest) (EffectivePage, error)
	ListPolicies(context.Context, Actor, string, PageOptions) (PolicyPage, error)
	GetPolicy(context.Context, Actor, string, string) (PolicyDetail, error)
	ListPolicyVersions(context.Context, Actor, string, string, PageOptions) (VersionPage, error)
	GetPolicyVersion(context.Context, Actor, string, string, int64) (StoredPolicyVersion, error)
	ListRoles(context.Context, Actor, string, PageOptions) (RolePage, error)
	GetRole(context.Context, Actor, string, string) (RoleDetail, error)
	ListRoleVersions(context.Context, Actor, string, string, PageOptions) (VersionPage, error)
	GetRoleVersion(context.Context, Actor, string, string, int64) (StoredRoleVersion, error)
	ListRoleBindings(context.Context, Actor, string, PageOptions) (RoleBindingPage, error)
	GetRoleBinding(context.Context, Actor, string, string) (RoleBindingDetail, error)
	ListRoleBindingVersions(context.Context, Actor, string, string, PageOptions) (VersionPage, error)
	GetRoleBindingVersion(context.Context, Actor, string, string, int64) (StoredRoleBindingVersion, error)
	ListResourcePolicies(context.Context, Actor, string, PageOptions) (ResourcePolicyPage, error)
	GetResourcePolicy(context.Context, Actor, string, string) (ResourcePolicyDetail, error)
	ListResourcePolicyVersions(context.Context, Actor, string, string, PageOptions) (VersionPage, error)
	GetResourcePolicyVersion(context.Context, Actor, string, string, int64) (StoredResourcePolicyVersion, error)
	ClonePolicy(context.Context, Actor, string, string, string, *int64) (Plan, error)
	CloneRole(context.Context, Actor, string, string, string, *int64) (Plan, error)
	DeleteDocument(context.Context, Actor, string, DocumentRef, int64, string) (ApplyOutcome, error)
	Reconciliation(context.Context, Actor, string) (ProjectionStatus, error)
}

// TenantResolver resolves an authenticated organization slug.
type TenantResolver interface {
	GetTenant(ctx context.Context, slug string) (*types.Organization, error)
}

// Handler exposes the IAM application through caller-owned Huma registration.
type Handler struct {
	service     Application
	tenants     TenantResolver
	orgNotFound error
}

// NewHandler constructs the test/runtime transport without registering it globally.
func NewHandler(service Application, tenants TenantResolver, orgNotFound ...error) *Handler {
	h := &Handler{service: service, tenants: tenants}
	if len(orgNotFound) > 0 {
		h.orgNotFound = orgNotFound[0]
	}
	return h
}

// RegisterRoutes mounts IAM routes without dereferencing the application.
func (h *Handler) RegisterRoutes(api huma.API) {
	const base = "/api/v1/tenants/{org}/iam/"
	huma.Register(api, iamOperation("listIAMPolicies", http.MethodGet, base+"policies"), h.listPolicies)
	huma.Register(api, iamOperation("getIAMPolicy", http.MethodGet, base+"policies/{name}"), h.getPolicy)
	huma.Register(api, iamOperation("listIAMPolicyVersions", http.MethodGet, base+"policies/{name}/versions"), h.listPolicyVersions)
	huma.Register(api, iamOperation("getIAMPolicyVersion", http.MethodGet, base+"policies/{name}/versions/{version}"), h.getPolicyVersion)
	huma.Register(api, iamOperation("cloneIAMPolicy", http.MethodPost, base+"policies/{name}/clone"), h.clonePolicy)
	huma.Register(api, iamOperation("deleteIAMPolicy", http.MethodDelete, base+"policies/{name}"), h.deletePolicy)
	huma.Register(api, iamOperation("listIAMRoles", http.MethodGet, base+"roles"), h.listRoles)
	huma.Register(api, iamOperation("getIAMRole", http.MethodGet, base+"roles/{name}"), h.getRole)
	huma.Register(api, iamOperation("listIAMRoleVersions", http.MethodGet, base+"roles/{name}/versions"), h.listRoleVersions)
	huma.Register(api, iamOperation("getIAMRoleVersion", http.MethodGet, base+"roles/{name}/versions/{version}"), h.getRoleVersion)
	huma.Register(api, iamOperation("cloneIAMRole", http.MethodPost, base+"roles/{name}/clone"), h.cloneRole)
	huma.Register(api, iamOperation("deleteIAMRole", http.MethodDelete, base+"roles/{name}"), h.deleteRole)
	huma.Register(api, iamOperation("listIAMRoleBindings", http.MethodGet, base+"role-bindings"), h.listRoleBindings)
	huma.Register(api, iamOperation("getIAMRoleBinding", http.MethodGet, base+"role-bindings/{name}"), h.getRoleBinding)
	huma.Register(api, iamOperation("listIAMRoleBindingVersions", http.MethodGet, base+"role-bindings/{name}/versions"), h.listRoleBindingVersions)
	huma.Register(api, iamOperation("getIAMRoleBindingVersion", http.MethodGet, base+"role-bindings/{name}/versions/{version}"), h.getRoleBindingVersion)
	huma.Register(api, iamOperation("listIAMResourcePolicies", http.MethodGet, base+"resource-policies"), h.listResourcePolicies)
	huma.Register(api, iamOperation("getIAMResourcePolicy", http.MethodGet, base+"resource-policies/{name}"), h.getResourcePolicy)
	huma.Register(api, iamOperation("listIAMResourcePolicyVersions", http.MethodGet, base+"resource-policies/{name}/versions"), h.listResourcePolicyVersions)
	huma.Register(api, iamOperation("getIAMResourcePolicyVersion", http.MethodGet, base+"resource-policies/{name}/versions/{version}"), h.getResourcePolicyVersion)
	huma.Register(api, iamOperation("deleteIAMResourcePolicy", http.MethodDelete, base+"resource-policies/{name}"), h.deleteResourcePolicy)
	huma.Register(api, iamOperation("simulateIAM", http.MethodPost, base+"simulate"), h.simulate)
	huma.Register(api, iamOperation("effectiveIAM", http.MethodGet, base+"effective"), h.effective)
	huma.Register(api, iamOperation("getIAMReconciliation", http.MethodGet, base+"reconciliation"), h.reconciliation)
	huma.Register(api, iamOperation("planIAM", http.MethodPost, base+"plan"), h.plan)
	huma.Register(api, iamOperation("applyIAM", http.MethodPost, base+"apply"), h.apply)
}

func iamOperation(id, method, path string) huma.Operation {
	return huma.Operation{
		OperationID: id, Method: method, Path: path, Summary: id,
		Security: httpserver.SecurityRequirement(),
		Errors:   []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity},
	}
}

func (h *Handler) authorize(ctx context.Context, slug string) (Actor, string, error) {
	identity := httpserver.IdentityFromContext(ctx)
	if identity == nil {
		return Actor{}, "", huma.Error401Unauthorized("unauthenticated")
	}
	if !identity.MemberOf(slug) {
		return Actor{}, "", huma.Error403Forbidden("not a member of this organization")
	}
	org, err := h.tenants.GetTenant(ctx, slug)
	if h.orgNotFound != nil && errors.Is(err, h.orgNotFound) {
		return Actor{}, "", huma.Error404NotFound("organization not found")
	}
	if err != nil {
		return Actor{}, "", err
	}
	return Actor{UserID: identity.Subject, Source: "rest"}, org.ID, nil
}

type listIAMInput struct {
	Org   string `path:"org"`
	Limit int    `query:"limit" minimum:"0" maximum:"200"`
	After string `query:"after"`
}

func (in *listIAMInput) options() PageOptions { return PageOptions{Limit: in.Limit, After: in.After} }

type documentIAMInput struct {
	Org  string `path:"org"`
	Name string `path:"name"`
}

type versionsIAMInput struct {
	Org   string `path:"org"`
	Name  string `path:"name"`
	Limit int    `query:"limit" minimum:"0" maximum:"200"`
	After string `query:"after"`
}

type versionIAMInput struct {
	Org     string `path:"org"`
	Name    string `path:"name"`
	Version int64  `path:"version" minimum:"1"`
}

type cloneIAMInput struct {
	Org  string `path:"org"`
	Name string `path:"name"`
	Body struct {
		Name             string `json:"name"`
		ExpectedRevision *int64 `json:"expectedRevision,omitempty"`
	}
}

type deleteIAMInput struct {
	Org              string `path:"org"`
	Name             string `path:"name"`
	ExpectedRevision int64  `query:"expectedRevision" required:"true" minimum:"1"`
	IdempotencyKey   string `header:"Idempotency-Key" required:"true"`
}

type orgIAMInput struct {
	Org string `path:"org"`
}

type policyPageOutput struct{ Body PolicyPage }
type rolePageOutput struct{ Body RolePage }
type roleBindingPageOutput struct{ Body RoleBindingPage }
type resourcePolicyPageOutput struct{ Body ResourcePolicyPage }
type policyDetailOutput struct{ Body PolicyDetail }
type roleDetailOutput struct{ Body RoleDetail }
type roleBindingDetailOutput struct{ Body RoleBindingDetail }
type resourcePolicyDetailOutput struct{ Body ResourcePolicyDetail }
type versionPageOutput struct{ Body VersionPage }
type policyVersionOutput struct{ Body StoredPolicyVersion }
type roleVersionOutput struct{ Body StoredRoleVersion }
type roleBindingVersionOutput struct{ Body StoredRoleBindingVersion }
type resourcePolicyVersionOutput struct{ Body StoredResourcePolicyVersion }
type reconciliationOutput struct{ Body ProjectionStatus }
type explanationOutput struct{ Body Explanation }
type effectiveOutput struct{ Body EffectivePage }

func (h *Handler) listPolicies(ctx context.Context, in *listIAMInput) (*policyPageOutput, error) {
	actor, orgID, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	page, err := h.service.ListPolicies(ctx, actor, orgID, in.options())
	return &policyPageOutput{Body: page}, mapIAMError(err)
}
func (h *Handler) getPolicy(ctx context.Context, in *documentIAMInput) (*policyDetailOutput, error) {
	actor, orgID, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	document, err := h.service.GetPolicy(ctx, actor, orgID, in.Name)
	return &policyDetailOutput{Body: document}, mapIAMError(err)
}
func (h *Handler) listPolicyVersions(ctx context.Context, in *versionsIAMInput) (*versionPageOutput, error) {
	actor, orgID, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	page, err := h.service.ListPolicyVersions(ctx, actor, orgID, in.Name, PageOptions{Limit: in.Limit, After: in.After})
	return &versionPageOutput{Body: page}, mapIAMError(err)
}
func (h *Handler) getPolicyVersion(ctx context.Context, in *versionIAMInput) (*policyVersionOutput, error) {
	actor, orgID, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	document, err := h.service.GetPolicyVersion(ctx, actor, orgID, in.Name, in.Version)
	return &policyVersionOutput{Body: document}, mapIAMError(err)
}
func (h *Handler) clonePolicy(ctx context.Context, in *cloneIAMInput) (*planOutput, error) {
	actor, orgID, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	plan, err := h.service.ClonePolicy(ctx, actor, orgID, in.Name, in.Body.Name, in.Body.ExpectedRevision)
	return &planOutput{Body: plan}, mapIAMError(err)
}
func (h *Handler) deletePolicy(ctx context.Context, in *deleteIAMInput) (*applyOutput, error) {
	return h.deleteDocument(ctx, in, DocumentPolicy)
}

func (h *Handler) listRoles(ctx context.Context, in *listIAMInput) (*rolePageOutput, error) {
	actor, orgID, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	page, err := h.service.ListRoles(ctx, actor, orgID, in.options())
	return &rolePageOutput{Body: page}, mapIAMError(err)
}
func (h *Handler) getRole(ctx context.Context, in *documentIAMInput) (*roleDetailOutput, error) {
	actor, orgID, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	document, err := h.service.GetRole(ctx, actor, orgID, in.Name)
	return &roleDetailOutput{Body: document}, mapIAMError(err)
}
func (h *Handler) listRoleVersions(ctx context.Context, in *versionsIAMInput) (*versionPageOutput, error) {
	actor, orgID, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	page, err := h.service.ListRoleVersions(ctx, actor, orgID, in.Name, PageOptions{Limit: in.Limit, After: in.After})
	return &versionPageOutput{Body: page}, mapIAMError(err)
}
func (h *Handler) getRoleVersion(ctx context.Context, in *versionIAMInput) (*roleVersionOutput, error) {
	actor, orgID, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	document, err := h.service.GetRoleVersion(ctx, actor, orgID, in.Name, in.Version)
	return &roleVersionOutput{Body: document}, mapIAMError(err)
}
func (h *Handler) cloneRole(ctx context.Context, in *cloneIAMInput) (*planOutput, error) {
	actor, orgID, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	plan, err := h.service.CloneRole(ctx, actor, orgID, in.Name, in.Body.Name, in.Body.ExpectedRevision)
	return &planOutput{Body: plan}, mapIAMError(err)
}
func (h *Handler) deleteRole(ctx context.Context, in *deleteIAMInput) (*applyOutput, error) {
	return h.deleteDocument(ctx, in, DocumentRole)
}

func (h *Handler) listRoleBindings(ctx context.Context, in *listIAMInput) (*roleBindingPageOutput, error) {
	actor, orgID, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	page, err := h.service.ListRoleBindings(ctx, actor, orgID, in.options())
	return &roleBindingPageOutput{Body: page}, mapIAMError(err)
}
func (h *Handler) getRoleBinding(ctx context.Context, in *documentIAMInput) (*roleBindingDetailOutput, error) {
	actor, orgID, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	document, err := h.service.GetRoleBinding(ctx, actor, orgID, in.Name)
	return &roleBindingDetailOutput{Body: document}, mapIAMError(err)
}
func (h *Handler) listRoleBindingVersions(ctx context.Context, in *versionsIAMInput) (*versionPageOutput, error) {
	actor, orgID, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	page, err := h.service.ListRoleBindingVersions(ctx, actor, orgID, in.Name, PageOptions{Limit: in.Limit, After: in.After})
	return &versionPageOutput{Body: page}, mapIAMError(err)
}
func (h *Handler) getRoleBindingVersion(ctx context.Context, in *versionIAMInput) (*roleBindingVersionOutput, error) {
	actor, orgID, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	document, err := h.service.GetRoleBindingVersion(ctx, actor, orgID, in.Name, in.Version)
	return &roleBindingVersionOutput{Body: document}, mapIAMError(err)
}

func (h *Handler) listResourcePolicies(ctx context.Context, in *listIAMInput) (*resourcePolicyPageOutput, error) {
	actor, orgID, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	page, err := h.service.ListResourcePolicies(ctx, actor, orgID, in.options())
	return &resourcePolicyPageOutput{Body: page}, mapIAMError(err)
}
func (h *Handler) getResourcePolicy(ctx context.Context, in *documentIAMInput) (*resourcePolicyDetailOutput, error) {
	actor, orgID, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	document, err := h.service.GetResourcePolicy(ctx, actor, orgID, in.Name)
	return &resourcePolicyDetailOutput{Body: document}, mapIAMError(err)
}
func (h *Handler) listResourcePolicyVersions(ctx context.Context, in *versionsIAMInput) (*versionPageOutput, error) {
	actor, orgID, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	page, err := h.service.ListResourcePolicyVersions(ctx, actor, orgID, in.Name, PageOptions{Limit: in.Limit, After: in.After})
	return &versionPageOutput{Body: page}, mapIAMError(err)
}
func (h *Handler) getResourcePolicyVersion(ctx context.Context, in *versionIAMInput) (*resourcePolicyVersionOutput, error) {
	actor, orgID, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	document, err := h.service.GetResourcePolicyVersion(ctx, actor, orgID, in.Name, in.Version)
	return &resourcePolicyVersionOutput{Body: document}, mapIAMError(err)
}
func (h *Handler) deleteResourcePolicy(ctx context.Context, in *deleteIAMInput) (*applyOutput, error) {
	return h.deleteDocument(ctx, in, DocumentResourcePolicy)
}

func (h *Handler) deleteDocument(ctx context.Context, in *deleteIAMInput, kind DocumentKind) (*applyOutput, error) {
	actor, orgID, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	outcome, err := h.service.DeleteDocument(ctx, actor, orgID, DocumentRef{Kind: kind, Name: in.Name}, in.ExpectedRevision, in.IdempotencyKey)
	return &applyOutput{Body: outcome}, mapIAMError(err)
}

func (h *Handler) reconciliation(ctx context.Context, in *orgIAMInput) (*reconciliationOutput, error) {
	actor, orgID, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	status, err := h.service.Reconciliation(ctx, actor, orgID)
	return &reconciliationOutput{Body: status}, mapIAMError(err)
}

type simulateIAMInput struct {
	Org  string `path:"org"`
	Body SimulationRequest
}

func (h *Handler) simulate(ctx context.Context, in *simulateIAMInput) (*explanationOutput, error) {
	actor, orgID, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	if in.Body.OrgID != orgID {
		return nil, huma.Error422UnprocessableEntity("cross_organization")
	}
	explanation, err := h.service.Simulate(ctx, actor, in.Body)
	return &explanationOutput{Body: explanation}, mapIAMError(err)
}

type effectiveIAMInput struct {
	Org           string       `path:"org"`
	SubjectUserID string       `query:"subjectUserId"`
	Action        authz.Action `query:"action"`
	ResourceIRN   string       `query:"resourceIrn"`
	ClusterID     string       `query:"clusterId"`
	Limit         int          `query:"limit" minimum:"0" maximum:"200"`
	After         string       `query:"after"`
}

func (h *Handler) effective(ctx context.Context, in *effectiveIAMInput) (*effectiveOutput, error) {
	actor, orgID, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	page, err := h.service.EffectiveAccess(ctx, actor, EffectiveRequest{
		OrgID: orgID, SubjectUserID: in.SubjectUserID, Action: in.Action, ResourceIRN: in.ResourceIRN,
		ClusterID: in.ClusterID, Limit: in.Limit, After: in.After,
	})
	return &effectiveOutput{Body: page}, mapIAMError(err)
}

type planInput struct {
	Org  string `path:"org"`
	Body PlanRequest
}

type planOutput struct{ Body Plan }

func (h *Handler) plan(ctx context.Context, in *planInput) (*planOutput, error) {
	actor, orgID, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	if in.Body.OrgID != "" && in.Body.OrgID != orgID {
		return nil, huma.Error422UnprocessableEntity("cross_organization")
	}
	in.Body.OrgID = orgID
	plan, err := h.service.Plan(ctx, actor, in.Body)
	if err != nil {
		return nil, mapIAMError(err)
	}
	return &planOutput{Body: plan}, nil
}

type applyInput struct {
	Org  string `path:"org"`
	Body struct {
		Plan           Plan   `json:"plan"`
		IdempotencyKey string `json:"idempotencyKey"`
	}
}

type applyOutput struct{ Body ApplyOutcome }

func (h *Handler) apply(ctx context.Context, in *applyInput) (*applyOutput, error) {
	actor, orgID, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	if in.Body.Plan.OrgID != orgID {
		return nil, huma.Error422UnprocessableEntity("cross_organization")
	}
	outcome, err := h.service.Apply(ctx, actor, in.Body.Plan, in.Body.IdempotencyKey)
	if err != nil {
		return nil, mapIAMError(err)
	}
	return &applyOutput{Body: outcome}, nil
}

func mapIAMError(err error) error {
	if err == nil {
		return nil
	}
	var validation *ValidationError
	var validations ValidationErrors
	switch {
	case errors.Is(err, ErrPermissionDenied):
		return huma.Error403Forbidden("permission_denied")
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrResourceNotFound):
		return huma.Error404NotFound("not_found")
	case errors.Is(err, ErrResourceSelectionChanged):
		return huma.Error409Conflict("resource_selection_changed")
	case errors.Is(err, ErrSourceGenerationChanged):
		return huma.Error409Conflict("source_generation_changed")
	case errors.Is(err, ErrPublicationChanged):
		return huma.Error409Conflict("publication_changed")
	case errors.Is(err, ErrIdempotencyConflict):
		return huma.Error409Conflict("idempotency_conflict")
	case errors.Is(err, ErrLastEffectiveAdmin):
		return huma.Error409Conflict("last_effective_admin")
	case errors.Is(err, ErrApprovalExpired), errors.Is(err, ErrApprovalClosed):
		return huma.Error409Conflict("approval_unavailable")
	case errors.Is(err, ErrApprovalRevoked):
		return huma.Error403Forbidden("approval_revoked")
	case errors.Is(err, ErrPlanHash):
		return huma.Error409Conflict("plan_hash_mismatch")
	case errors.Is(err, ErrDefaultReadOnly):
		return huma.Error409Conflict("default_read_only")
	case errors.Is(err, ErrStalePlan), errors.Is(err, ErrStaleRevision):
		return huma.Error409Conflict("stale_plan")
	case errors.Is(err, ErrConflict), errors.Is(err, ErrTeamActiveReferences), errors.Is(err, ErrImmutableVersion):
		return huma.Error409Conflict(err.Error())
	case errors.As(err, &validation), errors.As(err, &validations),
		errors.Is(err, ErrInvalidReference), errors.Is(err, ErrInactiveSubject),
		errors.Is(err, ErrCompilerLimit), errors.Is(err, ErrResourceResolutionLimit), errors.Is(err, ErrResourceResolution):
		return huma.Error422UnprocessableEntity(err.Error())
	default:
		return err
	}
}
