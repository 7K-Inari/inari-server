package notifications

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

// SemanticHandler is the unregistered ModelV2 notification REST adapter.
type SemanticHandler struct {
	semantic   *SemanticService
	tenants    TenantResolver
	authorizer authz.SemanticAuthorizer
}

func NewSemanticHandler(svc *Service, tenants TenantResolver, authorizer authz.SemanticAuthorizer, registrationOnly ...bool) (*SemanticHandler, error) {
	if len(registrationOnly) > 1 {
		return nil, errors.New("notifications: invalid registration mode")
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
	huma.Register(api, huma.Operation{OperationID: "createNotificationEndpoint", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/notification-endpoints", Summary: "Create a notification endpoint (slack|webhook)", Security: httpserver.SecurityRequirement()}, h.create)
	huma.Register(api, huma.Operation{OperationID: "listNotificationEndpoints", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/notification-endpoints", Summary: "List notification endpoints", Security: httpserver.SecurityRequirement()}, h.list)
	huma.Register(api, huma.Operation{OperationID: "getNotificationEndpoint", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/notification-endpoints/{id}", Summary: "Get a notification endpoint", Security: httpserver.SecurityRequirement()}, h.get)
	huma.Register(api, huma.Operation{OperationID: "updateNotificationEndpoint", Method: http.MethodPut, Path: "/api/v1/tenants/{org}/notification-endpoints/{id}", Summary: "Update a notification endpoint", Security: httpserver.SecurityRequirement()}, h.update)
	huma.Register(api, huma.Operation{OperationID: "deleteNotificationEndpoint", Method: http.MethodDelete, Path: "/api/v1/tenants/{org}/notification-endpoints/{id}", Summary: "Delete a notification endpoint", Security: httpserver.SecurityRequirement()}, h.delete)
	huma.Register(api, huma.Operation{OperationID: "testNotificationEndpoint", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/notification-endpoints/{id}/test", Summary: "Send a test notification to an endpoint", Security: httpserver.SecurityRequirement()}, h.test)
}

func (h *SemanticHandler) create(ctx context.Context, in *createInput) (*endpointOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "notifications.endpoints.manage")
	if err != nil {
		return nil, err
	}
	endpoint, err := h.semantic.svc.CreateEndpoint(ctx, id.Subject, org.ID, EndpointInput{
		Name: in.Body.Name, Kind: in.Body.Kind, URL: in.Body.URL, Secret: in.Body.Secret, Events: in.Body.Events, Enabled: in.Body.Enabled,
	})
	if err != nil {
		return nil, validationError(err)
	}
	out := &endpointOutput{}
	out.Body.Endpoint = *endpoint
	return out, nil
}

type semanticNotificationListInput struct {
	Org    string `path:"org"`
	Limit  int    `query:"limit" minimum:"1" maximum:"100" default:"50"`
	Cursor string `query:"cursor" maxLength:"2048"`
}

type semanticNotificationListOutput struct {
	Body struct {
		Endpoints  []types.NotificationEndpoint `json:"endpoints"`
		NextCursor string                       `json:"nextCursor,omitempty"`
	}
}

func (h *SemanticHandler) list(ctx context.Context, in *semanticNotificationListInput) (*semanticNotificationListOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	page, err := h.semantic.List(ctx, h.subject(org, id), org.ID, SemanticListOptions{Limit: in.Limit, Cursor: in.Cursor})
	if errors.Is(err, errSemanticNotificationCursor) {
		return nil, huma.Error400BadRequest("cursor is invalid or does not match the notification query")
	}
	if err != nil {
		return nil, err
	}
	out := &semanticNotificationListOutput{}
	out.Body.Endpoints, out.Body.NextCursor = page.Endpoints, page.NextCursor
	return out, nil
}

func (h *SemanticHandler) get(ctx context.Context, in *getInput) (*endpointOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	endpoint, err := h.semantic.CheckEndpoint(ctx, h.subject(org, id), org.ID, in.ID, "notifications.endpoints.read")
	if err != nil {
		return nil, validationError(err)
	}
	out := &endpointOutput{}
	out.Body.Endpoint = *endpoint
	return out, nil
}

func (h *SemanticHandler) update(ctx context.Context, in *updateInput) (*endpointOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if _, err := h.semantic.CheckEndpoint(ctx, h.subject(org, id), org.ID, in.ID, "notifications.endpoints.manage"); err != nil {
		return nil, validationError(err)
	}
	endpoint, err := h.semantic.svc.UpdateEndpoint(ctx, id.Subject, org.ID, in.ID, EndpointInput{
		Name: in.Body.Name, URL: in.Body.URL, Secret: in.Body.Secret, Events: in.Body.Events, Enabled: in.Body.Enabled,
	})
	if err != nil {
		return nil, validationError(err)
	}
	out := &endpointOutput{}
	out.Body.Endpoint = *endpoint
	return out, nil
}

func (h *SemanticHandler) delete(ctx context.Context, in *deleteInput) (*deleteOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if _, err := h.semantic.CheckEndpoint(ctx, h.subject(org, id), org.ID, in.ID, "notifications.endpoints.manage"); err != nil {
		return nil, validationError(err)
	}
	if err := h.semantic.svc.DeleteEndpoint(ctx, id.Subject, org.ID, in.ID); err != nil {
		return nil, validationError(err)
	}
	return &deleteOutput{Status: http.StatusNoContent}, nil
}

func (h *SemanticHandler) test(ctx context.Context, in *testInput) (*testOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if _, err := h.semantic.CheckEndpoint(ctx, h.subject(org, id), org.ID, in.ID, "notifications.endpoints.manage"); err != nil {
		return nil, validationError(err)
	}
	delivery, err := h.semantic.svc.TestEndpoint(ctx, id.Subject, org.ID, in.ID)
	if err != nil {
		return nil, validationError(err)
	}
	out := &testOutput{}
	out.Body.Delivery = *delivery
	return out, nil
}
