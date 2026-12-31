package tenantzonefactory

import (
	"context"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/cloudaccounts"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/orgauth"
	"github.com/7K-Inari/inari-server/internal/types"
)

// SemanticHandler is the unregistered ModelV2 tenant-zone REST adapter.
type SemanticHandler struct {
	semantic   *SemanticService
	tenants    TenantResolver
	authorizer authz.SemanticAuthorizer
}

func NewSemanticHandler(svc *Service, tenants TenantResolver, authorizer authz.SemanticAuthorizer, registrationOnly ...bool) (*SemanticHandler, error) {
	if len(registrationOnly) > 1 {
		return nil, errors.New("tenantzonefactory: invalid registration mode")
	}
	if len(registrationOnly) == 1 && registrationOnly[0] {
		return &SemanticHandler{}, nil
	}
	semantic, err := NewSemanticService(svc, authorizer)
	if err != nil {
		return nil, err
	}
	return &SemanticHandler{semantic: semantic, tenants: tenants, authorizer: authorizer}, nil
}

func (h *SemanticHandler) authorize(ctx context.Context, slug string, action authz.Action) (*types.Organization, *authn.Identity, error) {
	return orgauth.AuthorizeSemantic(ctx, h.tenants, h.authorizer, slug, action)
}

func (h *SemanticHandler) subject(org *types.Organization, id *authn.Identity) authz.Subject {
	return authz.Subject{OrgID: authz.OrgID(org.ID), UserID: id.Subject}
}

func (h *SemanticHandler) RegisterRoutes(api huma.API) {
	huma.Register(api, huma.Operation{OperationID: "requestTenantZone", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/zones", Summary: "Request a new tenant zone (approval-gated by default)", Security: httpserver.SecurityRequirement()}, h.requestZone)
	huma.Register(api, huma.Operation{OperationID: "listTenantZones", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/zones", Summary: "List tenant zones owned by this org", Security: httpserver.SecurityRequirement()}, h.listZones)
	huma.Register(api, huma.Operation{OperationID: "getTenantZone", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/zones/{id}", Summary: "Get a tenant zone with its step sub-resources", Security: httpserver.SecurityRequirement()}, h.getZone)
	huma.Register(api, huma.Operation{OperationID: "resumeTenantZone", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/zones/{id}/resume", Summary: "Resume a zone after manual intervention (§10)", Security: httpserver.SecurityRequirement()}, h.resumeZone)
	huma.Register(api, huma.Operation{OperationID: "decommissionTenantZone", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/zones/{id}/decommission", Summary: "Decommission a tenant zone (approval-gated, ownership-checked)", Security: httpserver.SecurityRequirement()}, h.decommissionZone)
}

func (h *SemanticHandler) requestZone(ctx context.Context, in *requestZoneInput) (*requestZoneOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "zones.zones.manage")
	if err != nil {
		return nil, err
	}
	result, err := h.semantic.svc.RequestZone(ctx, id.Subject, RequestInput{
		Slug: in.Body.Slug, DisplayName: in.Body.DisplayName, OUID: in.Body.OUID, Region: in.Body.Region,
		Tier: in.Body.Tier, Tags: in.Body.Tags, ManagementAccountID: in.Body.ManagementAccountID, OwnerOrgID: org.ID,
	})
	if errors.Is(err, ErrSlugTaken) {
		return nil, huma.Error409Conflict("zone slug already in use")
	}
	if errors.Is(err, cloudaccounts.ErrNotFound) {
		return nil, huma.Error404NotFound("management cloud account not found")
	}
	if err != nil {
		return nil, err
	}
	out := &requestZoneOutput{}
	out.Body.Zone, out.Body.ApprovalID = *result.Zone, result.ApprovalID
	return out, nil
}

type semanticZoneListInput struct {
	Org    string `path:"org"`
	Limit  int    `query:"limit" minimum:"1" maximum:"100" default:"50"`
	Cursor string `query:"cursor" maxLength:"2048"`
}

type semanticZoneListOutput struct {
	Body struct {
		Zones      []types.TenantZone `json:"zones"`
		NextCursor string             `json:"nextCursor,omitempty"`
	}
}

func (h *SemanticHandler) listZones(ctx context.Context, in *semanticZoneListInput) (*semanticZoneListOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	page, err := h.semantic.List(ctx, h.subject(org, id), org.ID, SemanticListOptions{Limit: in.Limit, Cursor: in.Cursor})
	if errors.Is(err, errSemanticZoneCursor) {
		return nil, huma.Error400BadRequest("cursor is invalid or does not match the zone query")
	}
	if err != nil {
		return nil, err
	}
	out := &semanticZoneListOutput{}
	out.Body.Zones, out.Body.NextCursor = page.Zones, page.NextCursor
	return out, nil
}

func (h *SemanticHandler) getZone(ctx context.Context, in *zonePathInput) (*getZoneOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if _, err := h.semantic.CheckZone(ctx, h.subject(org, id), org.ID, in.ID, "zones.zones.read"); errors.Is(err, ErrZoneNotFound) {
		return nil, huma.Error404NotFound("zone not found")
	} else if err != nil {
		return nil, err
	}
	zone, steps, err := h.semantic.svc.GetZone(ctx, in.ID)
	if errors.Is(err, ErrZoneNotFound) {
		return nil, huma.Error404NotFound("zone not found")
	}
	if err != nil {
		return nil, err
	}
	out := &getZoneOutput{}
	out.Body.Zone, out.Body.Steps = *zone, steps
	return out, nil
}

func (h *SemanticHandler) resumeZone(ctx context.Context, in *zonePathInput) (*struct{}, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if _, err := h.semantic.CheckZone(ctx, h.subject(org, id), org.ID, in.ID, "zones.zones.manage"); errors.Is(err, ErrZoneNotFound) {
		return nil, huma.Error404NotFound("zone not found")
	} else if err != nil {
		return nil, err
	}
	if err := h.semantic.svc.ResumeZone(ctx, in.ID, id.Subject); errors.Is(err, ErrInvalidState) {
		return nil, huma.Error409Conflict(err.Error())
	} else if err != nil {
		return nil, err
	}
	return nil, nil
}

func (h *SemanticHandler) decommissionZone(ctx context.Context, in *zonePathInput) (*decommissionOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if _, err := h.semantic.CheckZone(ctx, h.subject(org, id), org.ID, in.ID, "zones.zones.manage"); errors.Is(err, ErrZoneNotFound) {
		return nil, huma.Error404NotFound("zone not found")
	} else if err != nil {
		return nil, err
	}
	approvalID, err := h.semantic.svc.RequestDecommission(ctx, id.Subject, in.ID)
	if errors.Is(err, ErrInvalidState) {
		return nil, huma.Error409Conflict(err.Error())
	}
	if err != nil {
		return nil, err
	}
	out := &decommissionOutput{}
	out.Body.ApprovalID = approvalID
	return out, nil
}
