// HTTP handlers for the approvals module (plan §5.2, basic approvals).
package approvals

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/types"
)

// TenantResolver resolves a tenant slug to its record (tenancy.Service).
type TenantResolver interface {
	GetTenant(ctx context.Context, slug string) (*types.Organization, error)
}

// Handler exposes the approvals REST surface.
type Handler struct {
	svc     *Service
	tenants TenantResolver
	authz   authz.Authorizer
	// roles backs the decide fallback that survives the tenant-freeze FGA
	// tuple sweep (RoleOf reads org_memberships). May be nil in route-only
	// wiring (export-openapi); the fallback then denies.
	roles PermissionResolver
}

func NewHandler(svc *Service, tenants TenantResolver, az authz.Authorizer, roles PermissionResolver) *Handler {
	return &Handler{svc: svc, tenants: tenants, authz: az, roles: roles}
}

// RegisterRoutes mounts the approvals API on the huma API instance.
func (h *Handler) RegisterRoutes(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID: "listApprovals",
		Method:      http.MethodGet,
		Path:        "/api/v1/tenants/{org}/approvals",
		Summary:     "List approval requests (default: pending)",
		Security:    httpserver.SecurityRequirement(),
	}, h.list)

	huma.Register(api, huma.Operation{
		OperationID: "inboxApprovals",
		Method:      http.MethodGet,
		Path:        "/api/v1/approvals/inbox",
		Summary:     "List pending approvals across all orgs the caller belongs to",
		Security:    httpserver.SecurityRequirement(),
	}, h.inbox)

	huma.Register(api, huma.Operation{
		OperationID: "getApproval",
		Method:      http.MethodGet,
		Path:        "/api/v1/tenants/{org}/approvals/{id}",
		Summary:     "Get one approval request",
		Security:    httpserver.SecurityRequirement(),
		Errors:      []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound},
	}, h.get)

	huma.Register(api, huma.Operation{
		OperationID: "decideApproval",
		Method:      http.MethodPost,
		Path:        "/api/v1/tenants/{org}/approvals/{id}/decide",
		Summary:     "Approve or reject a pending approval request",
		Security:    httpserver.SecurityRequirement(),
		Errors:      []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict},
	}, h.decide)

	huma.Register(api, huma.Operation{
		OperationID: "cancelApproval",
		Method:      http.MethodPost,
		Path:        "/api/v1/tenants/{org}/approvals/{id}/cancel",
		Summary:     "Withdraw a pending approval request (requester only)",
		Security:    httpserver.SecurityRequirement(),
		Errors:      []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict},
	}, h.cancel)

	huma.Register(api, huma.Operation{
		OperationID: "getApprovalConfig",
		Method:      http.MethodGet,
		Path:        "/api/v1/tenants/{org}/approval-config",
		Summary:     "Get the org's effective approval policy config",
		Security:    httpserver.SecurityRequirement(),
	}, h.getConfig)

	huma.Register(api, huma.Operation{
		OperationID: "updateApprovalConfig",
		Method:      http.MethodPut,
		Path:        "/api/v1/tenants/{org}/approval-config",
		Summary:     "Replace the org's approval policy config",
		Security:    httpserver.SecurityRequirement(),
	}, h.updateConfig)
}

func (h *Handler) authorizeOrg(ctx context.Context, slug, relation string) (*types.Organization, *authn.Identity, error) {
	id := httpserver.IdentityFromContext(ctx)
	if id == nil {
		return nil, nil, huma.Error401Unauthorized("unauthenticated")
	}
	if !id.MemberOf(slug) {
		return nil, nil, huma.Error403Forbidden("not a member of this organization")
	}
	org, err := h.tenants.GetTenant(ctx, slug)
	if errors.Is(err, tenancy.ErrOrgNotFound) {
		return nil, nil, huma.Error404NotFound("organization not found")
	}
	if err != nil {
		return nil, nil, err
	}
	ok, err := h.authz.Check(ctx, authz.UserObject(id.Subject), relation, authz.OrgObject(org.ID))
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		return nil, nil, huma.Error403Forbidden("insufficient permissions")
	}
	return org, id, nil
}

type listInput struct {
	Org       string `path:"org"`
	State     string `query:"state" doc:"Filter by state (pending|approved|rejected|cancelled|expired)"`
	Requester string `query:"requester" doc:"Pass 'me' for the caller's own requests (inbox filter)"`
}

type listOutput struct {
	Body struct {
		Approvals []types.ApprovalRequest `json:"approvals"`
	}
}

func (h *Handler) list(ctx context.Context, in *listInput) (*listOutput, error) {
	org, id, err := h.authorizeOrg(ctx, in.Org, authz.RelationTenantRead)
	if err != nil {
		return nil, err
	}
	if httpserver.InvalidText(in.State) || httpserver.InvalidText(in.Requester) {
		return nil, huma.Error400BadRequest("approval filters contain invalid text")
	}
	requester := in.Requester
	if requester == "me" {
		requester = "user:" + id.Subject
	}
	reqs, err := h.svc.List(ctx, org.ID, in.State, requester)
	if err != nil {
		return nil, err
	}
	out := &listOutput{}
	out.Body.Approvals = reqs
	return out, nil
}

type approvalPathInput struct {
	Org string `path:"org"`
	ID  string `path:"id"`
}

func normalizeApprovalID(id string) (string, error) {
	parsed, err := uuid.Parse(id)
	if err != nil {
		return "", huma.Error400BadRequest("approval id must be a valid UUID")
	}
	return parsed.String(), nil
}

// inboxListLimit bounds the caller-scoped inbox aggregate.
const (
	inboxDefaultLimit = 50
	inboxMaxLimit     = 200
)

type inboxInput struct {
	Limit int `query:"limit" doc:"Max items to return (default 50, max 200)"`
}

type inboxOutput struct {
	Body struct {
		Items []types.ApprovalRequest `json:"items"`
	}
}

// inbox aggregates pending approvals across every org the caller belongs to
// (JWT organization claim), guarded per org by the same viewer check as the
// per-tenant list route. Orgs that fail resolution or authorization are
// silently omitted — the inbox never 403s on partial access.
func (h *Handler) inbox(ctx context.Context, in *inboxInput) (*inboxOutput, error) {
	id := httpserver.IdentityFromContext(ctx)
	if id == nil {
		return nil, huma.Error401Unauthorized("unauthenticated")
	}
	limit := in.Limit
	if limit <= 0 {
		limit = inboxDefaultLimit
	}
	if limit > inboxMaxLimit {
		limit = inboxMaxLimit
	}
	items := []types.ApprovalRequest{}
	for _, slug := range id.Organizations {
		org, err := h.tenants.GetTenant(ctx, slug)
		if err != nil {
			continue // claim/org drift — omit silently
		}
		ok, err := h.authz.Check(ctx, authz.UserObject(id.Subject), authz.RelationTenantRead, authz.OrgObject(org.ID))
		if err != nil || !ok {
			continue
		}
		reqs, err := h.svc.List(ctx, org.ID, string(types.ApprovalStatePending), "")
		if err != nil {
			return nil, err
		}
		items = append(items, reqs...)
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].CreatedAt.Equal(items[j].CreatedAt) {
			return items[i].ID < items[j].ID
		}
		return items[i].CreatedAt.After(items[j].CreatedAt)
	})
	if len(items) > limit {
		items = items[:limit]
	}
	out := &inboxOutput{}
	out.Body.Items = items
	return out, nil
}

type approvalOutput struct {
	Body struct {
		Approval types.ApprovalRequest `json:"approval"`
	}
}

func (h *Handler) get(ctx context.Context, in *approvalPathInput) (*approvalOutput, error) {
	approvalID, err := normalizeApprovalID(in.ID)
	if err != nil {
		return nil, err
	}
	org, _, err := h.authorizeOrg(ctx, in.Org, authz.RelationTenantRead)
	if err != nil {
		return nil, err
	}
	req, err := h.svc.Get(ctx, org.ID, approvalID)
	if errors.Is(err, ErrNotFound) {
		return nil, huma.Error404NotFound("approval request not found")
	}
	if err != nil {
		return nil, err
	}
	out := &approvalOutput{}
	out.Body.Approval = *req
	return out, nil
}

func (h *Handler) cancel(ctx context.Context, in *approvalPathInput) (*approvalOutput, error) {
	approvalID, err := normalizeApprovalID(in.ID)
	if err != nil {
		return nil, err
	}
	org, id, err := h.authorizeOrg(ctx, in.Org, authz.RelationApprovalsManage)
	if err != nil {
		org, id, err = h.authorizeOrgFallback(ctx, in.Org, authz.PermApprovalsManage, err)
		if err != nil {
			return nil, err
		}
	}
	req, err := h.svc.Cancel(ctx, org.ID, approvalID, "user:"+id.Subject)
	if errors.Is(err, ErrNotFound) {
		return nil, huma.Error404NotFound("approval request not found")
	}
	if errors.Is(err, ErrAlreadyDecided) {
		return nil, huma.Error409Conflict("approval request already decided")
	}
	if errors.Is(err, ErrNotRequester) {
		return nil, huma.Error403Forbidden(err.Error())
	}
	if err != nil {
		return nil, err
	}
	out := &approvalOutput{}
	out.Body.Approval = *req
	return out, nil
}

type configPathInput struct {
	Org string `path:"org"`
}

type configOutput struct {
	Body struct {
		Config types.ApprovalConfig `json:"config"`
		OrgID  string               `json:"orgId"`
		// UpdatedAt is null when the org has no stored row and defaults apply.
		UpdatedAt *time.Time `json:"updatedAt"`
	}
}

func configBody(out *configOutput, rec *types.ApprovalConfigRecord) {
	out.Body.Config = rec.Config
	out.Body.OrgID = rec.OrgID
	out.Body.UpdatedAt = rec.UpdatedAt
}

func (h *Handler) getConfig(ctx context.Context, in *configPathInput) (*configOutput, error) {
	org, _, err := h.authorizeOrg(ctx, in.Org, authz.RelationTenantRead)
	if err != nil {
		return nil, err
	}
	rec, err := h.svc.GetConfig(ctx, org.ID)
	if err != nil {
		return nil, err
	}
	out := &configOutput{}
	configBody(out, rec)
	return out, nil
}

type updateConfigInput struct {
	Org  string `path:"org"`
	Body struct {
		Config types.ApprovalConfig `json:"config"`
	}
}

func (h *Handler) updateConfig(ctx context.Context, in *updateConfigInput) (*configOutput, error) {
	org, id, err := h.authorizeOrg(ctx, in.Org, authz.RelationApprovalsManage)
	if err != nil {
		return nil, err
	}
	rec, err := h.svc.UpdateConfig(ctx, "user:"+id.Subject, org.ID, in.Body.Config)
	if errors.Is(err, ErrInvalidConfig) {
		return nil, huma.Error422UnprocessableEntity(err.Error())
	}
	if err != nil {
		return nil, err
	}
	out := &configOutput{}
	configBody(out, rec)
	return out, nil
}

type decideInput struct {
	Org  string `path:"org"`
	ID   string `path:"id"`
	Body struct {
		Approve bool   `json:"approve"`
		Reason  string `json:"reason,omitempty"`
	}
}

type decideOutput struct {
	Body struct {
		Approval types.ApprovalRequest `json:"approval"`
	}
}

// authorizePlatform checks the caller holds org_creator on platform:inari
// (platform-admin, synced from the Keycloak platform-admins group).
func (h *Handler) authorizePlatform(ctx context.Context) error {
	id := httpserver.IdentityFromContext(ctx)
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

// authorizeOrgPermission is the last-resort decide authorization: a
// DB-backed org permission check (the memberships→roles projection survives
// the tenant-freeze FGA tuple sweep, unlike the OpenFGA org check in
// authorizeOrg).
func (h *Handler) authorizeOrgPermission(ctx context.Context, orgID, permission string) error {
	id := httpserver.IdentityFromContext(ctx)
	if id == nil {
		return huma.Error401Unauthorized("unauthenticated")
	}
	if h.roles == nil {
		return huma.Error403Forbidden("insufficient permissions")
	}
	ok, err := h.roles.HasPermission(ctx, orgID, id.Subject, permission)
	if err != nil {
		return err
	}
	if !ok {
		return huma.Error403Forbidden("insufficient permissions")
	}
	return nil
}

// authorizeOrgFallback authorizes org access when the primary FGA check
// fails: platform org_creator first, then the DB-backed org permission
// (issue #74: a tenant freeze sweeps the org's FGA tuples before its
// lifecycle approval is resolved, so even legitimate actors lose org-level
// access; org-admins are not org_creators and the DB projection survives
// the sweep). Returns the original cause when every layer denies.
func (h *Handler) authorizeOrgFallback(ctx context.Context, slug, permission string, cause error) (*types.Organization, *authn.Identity, error) {
	if perr := h.authorizePlatform(ctx); perr != nil {
		orgID := ""
		if org, rerr := h.tenants.GetTenant(ctx, slug); rerr == nil {
			orgID = org.ID
		}
		if orgID == "" {
			return nil, nil, cause
		}
		if rerr := h.authorizeOrgPermission(ctx, orgID, permission); rerr != nil {
			return nil, nil, cause
		}
	}
	id := httpserver.IdentityFromContext(ctx)
	org, err := h.tenants.GetTenant(ctx, slug)
	if err != nil {
		return nil, nil, err
	}
	return org, id, nil
}

func (h *Handler) decide(ctx context.Context, in *decideInput) (*decideOutput, error) {
	approvalID, err := normalizeApprovalID(in.ID)
	if err != nil {
		return nil, err
	}
	org, id, err := h.authorizeOrg(ctx, in.Org, authz.RelationApprovalsManage)
	if err != nil {
		org, id, err = h.authorizeOrgFallback(ctx, in.Org, authz.PermApprovalsManage, err)
		if err != nil {
			return nil, err
		}
	}
	req, err := h.svc.Decide(ctx, org.ID, approvalID, id.Subject, in.Body.Approve, in.Body.Reason)
	if errors.Is(err, ErrNotFound) {
		return nil, huma.Error404NotFound("approval request not found")
	}
	if errors.Is(err, ErrAlreadyDecided) {
		return nil, huma.Error409Conflict("approval request already decided")
	}
	if errors.Is(err, ErrSelfApproval) || errors.Is(err, ErrApproverRole) {
		return nil, huma.Error403Forbidden(err.Error())
	}
	if err != nil {
		return nil, err
	}
	out := &decideOutput{}
	out.Body.Approval = *req
	return out, nil
}
