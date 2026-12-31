package platformresources

import (
	"context"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/httpserver"
)

func (h *SemanticHandler) RegisterRoutes(api huma.API) {
	huma.Register(api, huma.Operation{OperationID: "listPlatformResources", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/platform-resources", Summary: "List tenant platform resources (keycloak realm/client, dns zone, namespace)", Security: httpserver.SecurityRequirement()}, h.list)
	huma.Register(api, huma.Operation{OperationID: "getPlatformResource", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/platform-resources/{id}", Summary: "Get one tenant platform resource", Security: httpserver.SecurityRequirement()}, h.get)
	huma.Register(api, huma.Operation{OperationID: "reconcilePlatformResources", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/platform-resources/reconcile", Summary: "Force re-reconciliation of tenant platform resources (ops)", Security: httpserver.SecurityRequirement()}, h.reconcile)
}

func (h *SemanticHandler) list(ctx context.Context, in *listInput) (*listOutput, error) {
	org, _, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	resources, err := h.svc.List(ctx, org.ID)
	if err != nil {
		return nil, err
	}
	out := &listOutput{}
	out.Body.Resources = make([]resourceView, 0, len(resources))
	for i := range resources {
		out.Body.Resources = append(out.Body.Resources, toView(&resources[i]))
	}
	return out, nil
}

func (h *SemanticHandler) get(ctx context.Context, in *getInput) (*getOutput, error) {
	org, _, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	resource, err := h.svc.Get(ctx, org.ID, in.ID)
	if errors.Is(err, ErrResourceNotFound) {
		return nil, huma.Error404NotFound("platform resource not found")
	}
	if err != nil {
		return nil, err
	}
	out := &getOutput{}
	out.Body.Resource = toView(resource)
	return out, nil
}

func (h *SemanticHandler) reconcile(ctx context.Context, in *reconcileInput) (*reconcileOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "clusters.register")
	if err != nil {
		return nil, err
	}
	count, notified, err := h.svc.RequestReconcile(ctx, id.Subject, org)
	if err != nil {
		return nil, err
	}
	out := &reconcileOutput{Status: http.StatusAccepted}
	out.Body.ResourcesReRequested, out.Body.ClustersNotified = count, notified
	return out, nil
}
