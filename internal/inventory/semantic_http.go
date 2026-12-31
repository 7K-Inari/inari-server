package inventory

import (
	"context"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/orgauth"
	"github.com/7K-Inari/inari-server/internal/types"
)

// SemanticHandler is the unregistered ModelV2 inventory REST adapter.
type SemanticHandler struct {
	semantic   *SemanticService
	tenants    TenantResolver
	authorizer authz.SemanticAuthorizer
}

func NewSemanticHandler(svc *Service, tenants TenantResolver, authorizer authz.SemanticAuthorizer, registrationOnly ...bool) (*SemanticHandler, error) {
	if len(registrationOnly) > 1 {
		return nil, errors.New("inventory: invalid registration mode")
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

func (h *SemanticHandler) authorize(ctx context.Context, slug string) (*types.Organization, *authn.Identity, error) {
	return orgauth.AuthorizeSemantic(ctx, h.tenants, h.authorizer, slug, "organization.read")
}

func (h *SemanticHandler) RegisterRoutes(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID: "listInstances", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/instances",
		Summary: "List resource instances (filterable by cluster, item, health, owner team)", Security: httpserver.SecurityRequirement(),
	}, h.list)
	huma.Register(api, huma.Operation{
		OperationID: "getInstance", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/instances/{id}",
		Summary: "Get one resource instance with version badge", Security: httpserver.SecurityRequirement(),
	}, h.get)
}

type semanticListInput struct {
	Org       string `path:"org"`
	Cluster   string `query:"cluster"`
	Item      string `query:"item"`
	Health    string `query:"health"`
	OwnerTeam string `query:"ownerTeam"`
	Limit     int    `query:"limit" minimum:"1" maximum:"100" default:"50"`
	Cursor    string `query:"cursor" maxLength:"2048"`
}

type semanticListOutput struct {
	Body struct {
		Instances  []InstanceView `json:"instances"`
		NextCursor string         `json:"nextCursor,omitempty"`
	}
}

func (h *SemanticHandler) list(ctx context.Context, in *semanticListInput) (*semanticListOutput, error) {
	org, id, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	for _, value := range []string{in.Cluster, in.Item, in.Health, in.OwnerTeam} {
		if httpserver.InvalidText(value) {
			return nil, huma.Error400BadRequest("instance filters contain invalid text")
		}
	}
	page, err := h.semantic.List(ctx, authz.Subject{OrgID: authz.OrgID(org.ID), UserID: id.Subject}, org.ID, SemanticListOptions{
		Filters: ListFilters{ClusterID: in.Cluster, ItemID: in.Item, Health: in.Health, OwnerTeam: in.OwnerTeam}, Limit: in.Limit, Cursor: in.Cursor,
	})
	if errors.Is(err, errSemanticInventoryCursor) {
		return nil, huma.Error400BadRequest("cursor is invalid or does not match the inventory query")
	}
	if err != nil {
		return nil, err
	}
	out := &semanticListOutput{}
	out.Body.Instances = page.Instances
	out.Body.NextCursor = page.NextCursor
	return out, nil
}

func (h *SemanticHandler) get(ctx context.Context, in *getInput) (*getOutput, error) {
	org, id, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	instance, err := h.semantic.Get(ctx, authz.Subject{OrgID: authz.OrgID(org.ID), UserID: id.Subject}, org.ID, in.ID)
	if errors.Is(err, ErrInstanceNotFound) {
		return nil, huma.Error404NotFound("instance not found")
	}
	if err != nil {
		return nil, err
	}
	out := &getOutput{}
	out.Body.Instance = *instance
	return out, nil
}
