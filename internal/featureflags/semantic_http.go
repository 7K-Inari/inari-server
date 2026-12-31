package featureflags

import (
	"context"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/httpserver"
)

func (h *SemanticHandler) RegisterRoutes(api huma.API) {
	huma.Register(api, huma.Operation{OperationID: "listPlatformFeatureFlags", Method: http.MethodGet, Path: "/api/v1/platform/feature-flags", Summary: "List the runtime feature-flag catalog with platform effective values", Security: httpserver.SecurityRequirement()}, h.listPlatform)
	huma.Register(api, huma.Operation{OperationID: "setPlatformFeatureFlag", Method: http.MethodPut, Path: "/api/v1/platform/feature-flags/{key}", Summary: "Set a platform-scoped feature-flag value", Security: httpserver.SecurityRequirement()}, h.setPlatform)
	huma.Register(api, huma.Operation{OperationID: "clearPlatformFeatureFlag", Method: http.MethodDelete, Path: "/api/v1/platform/feature-flags/{key}", Summary: "Revert a platform-scoped feature flag to its built-in default", Security: httpserver.SecurityRequirement()}, h.clearPlatform)
	huma.Register(api, huma.Operation{OperationID: "listClusterFeatureFlags", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/clusters/{id}/feature-flags", Summary: "List the feature-flag catalog with per-cluster effective values", Security: httpserver.SecurityRequirement()}, h.listCluster)
	huma.Register(api, huma.Operation{OperationID: "setClusterFeatureFlag", Method: http.MethodPut, Path: "/api/v1/tenants/{org}/clusters/{id}/feature-flags/{key}", Summary: "Set a cluster-scoped feature-flag override (tenant admin/operator)", Security: httpserver.SecurityRequirement()}, h.setCluster)
	huma.Register(api, huma.Operation{OperationID: "clearClusterFeatureFlag", Method: http.MethodDelete, Path: "/api/v1/tenants/{org}/clusters/{id}/feature-flags/{key}", Summary: "Revert a cluster-scoped feature-flag override to the platform default", Security: httpserver.SecurityRequirement()}, h.clearCluster)
}

func (h *SemanticHandler) listPlatform(ctx context.Context, in *struct{}) (*listFlagsOutput, error) {
	if _, err := h.authorizePlatform(ctx); err != nil {
		return nil, err
	}
	if err := h.legacy.requireService(); err != nil {
		return nil, err
	}
	out := &listFlagsOutput{}
	for _, definition := range Catalog() {
		if !definition.AllowsScope(ScopePlatform) {
			continue
		}
		view, err := h.legacy.view(ctx, definition, ScopePlatform, "")
		if err != nil {
			return nil, err
		}
		out.Body.Flags = append(out.Body.Flags, view)
	}
	return out, nil
}

func (h *SemanticHandler) setPlatform(ctx context.Context, in *setFlagInput) (*struct{}, error) {
	actor, err := h.authorizePlatform(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.legacy.requireService(); err != nil {
		return nil, err
	}
	return nil, writeError(h.legacy.svc.Set(ctx, actor, "", in.Key, ScopePlatform, "", in.Body.Value))
}

func (h *SemanticHandler) clearPlatform(ctx context.Context, in *flagKeyInput) (*struct{}, error) {
	actor, err := h.authorizePlatform(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.legacy.requireService(); err != nil {
		return nil, err
	}
	return nil, writeError(h.legacy.svc.Clear(ctx, actor, "", in.Key, ScopePlatform, ""))
}

func (h *SemanticHandler) listCluster(ctx context.Context, in *clusterFlagsInput) (*listFlagsOutput, error) {
	if _, _, err := h.authorizeCluster(ctx, in.Org, in.ID, "clusters.feature_flags.read"); err != nil {
		return nil, err
	}
	if err := h.legacy.requireService(); err != nil {
		return nil, err
	}
	out := &listFlagsOutput{}
	for _, definition := range Catalog() {
		if !definition.AllowsScope(ScopeCluster) {
			continue
		}
		view, err := h.legacy.view(ctx, definition, ScopeCluster, in.ID)
		if err != nil {
			return nil, err
		}
		out.Body.Flags = append(out.Body.Flags, view)
	}
	return out, nil
}

func (h *SemanticHandler) setCluster(ctx context.Context, in *setClusterFlagInput) (*struct{}, error) {
	org, id, err := h.authorizeCluster(ctx, in.Org, in.ID, "clusters.feature_flags.manage")
	if err != nil {
		return nil, err
	}
	if err := h.legacy.requireService(); err != nil {
		return nil, err
	}
	return nil, writeError(h.legacy.svc.Set(ctx, id.Subject, org.ID, in.Key, ScopeCluster, in.ID, in.Body.Value))
}

func (h *SemanticHandler) clearCluster(ctx context.Context, in *clearClusterFlagInput) (*struct{}, error) {
	org, id, err := h.authorizeCluster(ctx, in.Org, in.ID, "clusters.feature_flags.manage")
	if err != nil {
		return nil, err
	}
	if err := h.legacy.requireService(); err != nil {
		return nil, err
	}
	return nil, writeError(h.legacy.svc.Clear(ctx, id.Subject, org.ID, in.Key, ScopeCluster, in.ID))
}
