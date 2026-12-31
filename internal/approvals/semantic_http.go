package approvals

import (
	"context"
	"errors"
	"net/http"
	"sort"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/orgauth"
	"github.com/7K-Inari/inari-server/internal/types"
)

// SemanticHandler is the unregistered ModelV2 approvals REST adapter.
type SemanticHandler struct {
	svc        *Service
	tenants    TenantResolver
	authorizer authz.SemanticAuthorizer
}

func NewSemanticHandler(svc *Service, tenants TenantResolver, authorizer authz.SemanticAuthorizer, registrationOnly ...bool) (*SemanticHandler, error) {
	if len(registrationOnly) > 1 {
		return nil, errors.New("approvals: invalid registration mode")
	}
	if len(registrationOnly) == 1 && registrationOnly[0] {
		return &SemanticHandler{}, nil
	}
	semantic, err := NewSemanticService(svc, authorizer)
	if err != nil {
		return nil, err
	}
	return &SemanticHandler{svc: semantic, tenants: tenants, authorizer: authorizer}, nil
}

func (h *SemanticHandler) authorize(ctx context.Context, slug string, action authz.Action) (*types.Organization, *authn.Identity, error) {
	return orgauth.AuthorizeSemantic(ctx, h.tenants, h.authorizer, slug, action)
}

func (h *SemanticHandler) RegisterRoutes(api huma.API) {
	huma.Register(api, huma.Operation{OperationID: "listApprovals", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/approvals", Summary: "List approval requests (default: pending)", Security: httpserver.SecurityRequirement()}, h.list)
	huma.Register(api, huma.Operation{OperationID: "inboxApprovals", Method: http.MethodGet, Path: "/api/v1/approvals/inbox", Summary: "List pending approvals across all orgs the caller belongs to", Security: httpserver.SecurityRequirement()}, h.inbox)
	huma.Register(api, huma.Operation{OperationID: "getApproval", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/approvals/{id}", Summary: "Get one approval request", Security: httpserver.SecurityRequirement(), Errors: []int{400, 401, 403, 404}}, h.get)
	huma.Register(api, huma.Operation{OperationID: "decideApproval", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/approvals/{id}/decide", Summary: "Approve or reject a pending approval request", Security: httpserver.SecurityRequirement(), Errors: []int{400, 401, 403, 404, 409}}, h.decide)
	huma.Register(api, huma.Operation{OperationID: "cancelApproval", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/approvals/{id}/cancel", Summary: "Withdraw a pending approval request (requester only)", Security: httpserver.SecurityRequirement(), Errors: []int{400, 401, 403, 404, 409}}, h.cancel)
	huma.Register(api, huma.Operation{OperationID: "getApprovalConfig", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/approval-config", Summary: "Get the org's effective approval policy config", Security: httpserver.SecurityRequirement()}, h.getConfig)
	huma.Register(api, huma.Operation{OperationID: "updateApprovalConfig", Method: http.MethodPut, Path: "/api/v1/tenants/{org}/approval-config", Summary: "Replace the org's approval policy config", Security: httpserver.SecurityRequirement()}, h.updateConfig)
}

type semanticApprovalListInput struct {
	Org       string `path:"org"`
	State     string `query:"state"`
	Requester string `query:"requester"`
	Limit     int    `query:"limit" minimum:"1" maximum:"100" default:"50"`
	Cursor    string `query:"cursor" maxLength:"2048"`
}

type semanticApprovalListOutput struct {
	Body struct {
		Approvals  []types.ApprovalRequest `json:"approvals"`
		NextCursor string                  `json:"nextCursor,omitempty"`
	}
}

func (h *SemanticHandler) list(ctx context.Context, in *semanticApprovalListInput) (*semanticApprovalListOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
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
	page, err := h.svc.ListSemantic(ctx, authz.Subject{OrgID: authz.OrgID(org.ID), UserID: id.Subject}, org.ID, SemanticListOptions{State: in.State, Requester: requester, Limit: in.Limit, Cursor: in.Cursor})
	if errors.Is(err, errSemanticApprovalCursor) {
		return nil, huma.Error400BadRequest("cursor is invalid or does not match the approval query")
	}
	if err != nil {
		return nil, err
	}
	out := &semanticApprovalListOutput{}
	out.Body.Approvals, out.Body.NextCursor = page.Approvals, page.NextCursor
	return out, nil
}

func (h *SemanticHandler) inbox(ctx context.Context, in *inboxInput) (*inboxOutput, error) {
	id := httpserver.IdentityFromContext(ctx)
	if id == nil {
		return nil, huma.Error401Unauthorized("unauthenticated")
	}
	if len(id.Organizations) > 100 {
		return nil, huma.Error422UnprocessableEntity("approval inbox organization claim exceeds 100 entries")
	}
	limit := in.Limit
	if limit <= 0 {
		limit = inboxDefaultLimit
	}
	if limit > inboxMaxLimit {
		limit = inboxMaxLimit
	}
	items := []types.ApprovalRequest{}
	work := 0
	for _, slug := range id.Organizations {
		org, err := h.tenants.GetTenant(ctx, slug)
		if err != nil {
			continue
		}
		if err := h.svc.checkSemanticOrganization(ctx, org.ID, id.Subject, "organization.read"); err != nil {
			continue
		}
		options := SemanticListOptions{State: string(types.ApprovalStatePending), Limit: 100}
		for {
			work += options.Limit
			if work > 1000 {
				return nil, huma.Error422UnprocessableEntity("approval inbox candidate work exceeds 1000")
			}
			page, err := h.svc.ListSemantic(ctx, authz.Subject{OrgID: authz.OrgID(org.ID), UserID: id.Subject}, org.ID, options)
			if err != nil {
				return nil, err
			}
			items = append(items, page.Approvals...)
			if page.NextCursor == "" {
				break
			}
			options.Cursor = page.NextCursor
		}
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

func (h *SemanticHandler) get(ctx context.Context, in *approvalPathInput) (*approvalOutput, error) {
	approvalID, err := normalizeApprovalID(in.ID)
	if err != nil {
		return nil, err
	}
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if err := h.svc.checkSemanticApproval(ctx, org.ID, approvalID, id.Subject, "approvals.requests.read"); errors.Is(err, ErrNotFound) {
		return nil, huma.Error404NotFound("approval request not found")
	} else if err != nil {
		return nil, err
	}
	request, err := h.svc.Get(ctx, org.ID, approvalID)
	if err != nil {
		return nil, err
	}
	out := &approvalOutput{}
	out.Body.Approval = *request
	return out, nil
}

func (h *SemanticHandler) cancel(ctx context.Context, in *approvalPathInput) (*approvalOutput, error) {
	approvalID, err := normalizeApprovalID(in.ID)
	if err != nil {
		return nil, err
	}
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if err := h.svc.checkSemanticApproval(ctx, org.ID, approvalID, id.Subject, "approvals.requests.decide"); err != nil {
		return nil, huma.Error403Forbidden("insufficient permissions")
	}
	request, err := h.svc.Cancel(ctx, org.ID, approvalID, "user:"+id.Subject)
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
	out.Body.Approval = *request
	return out, nil
}

func (h *SemanticHandler) getConfig(ctx context.Context, in *configPathInput) (*configOutput, error) {
	org, _, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	record, err := h.svc.GetConfig(ctx, org.ID)
	if err != nil {
		return nil, err
	}
	out := &configOutput{}
	configBody(out, record)
	return out, nil
}

func (h *SemanticHandler) updateConfig(ctx context.Context, in *updateConfigInput) (*configOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "approvals.policies.manage")
	if err != nil {
		return nil, err
	}
	record, err := h.svc.UpdateConfig(ctx, "user:"+id.Subject, org.ID, in.Body.Config)
	if errors.Is(err, ErrInvalidConfig) {
		return nil, huma.Error422UnprocessableEntity(err.Error())
	}
	if err != nil {
		return nil, err
	}
	out := &configOutput{}
	configBody(out, record)
	return out, nil
}

func (h *SemanticHandler) decide(ctx context.Context, in *decideInput) (*decideOutput, error) {
	approvalID, err := normalizeApprovalID(in.ID)
	if err != nil {
		return nil, err
	}
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	request, err := h.svc.Decide(ctx, org.ID, approvalID, id.Subject, in.Body.Approve, in.Body.Reason)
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
	out.Body.Approval = *request
	return out, nil
}
