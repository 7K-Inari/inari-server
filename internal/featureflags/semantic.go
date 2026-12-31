package featureflags

import (
	"context"
	"errors"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/orgauth"
	"github.com/7K-Inari/inari-server/internal/types"
)

// SemanticHandler separates tenant ModelV2 checks from platform break glass.
type SemanticHandler struct {
	legacy   *Handler
	tenants  TenantResolver
	clusters ClusterGetter
	semantic authz.SemanticAuthorizer
	platform authz.Authorizer
}

func NewSemanticHandler(svc *Service, resolver *Resolver, tenants TenantResolver, clusters ClusterGetter, semantic authz.SemanticAuthorizer, platform authz.Authorizer, envOverrides map[string]bool, registrationOnly ...bool) (*SemanticHandler, error) {
	if len(registrationOnly) > 1 {
		return nil, errors.New("featureflags: invalid registration mode")
	}
	if len(registrationOnly) == 1 && registrationOnly[0] {
		return &SemanticHandler{legacy: NewHandler(svc, resolver, tenants, clusters, platform, envOverrides)}, nil
	}
	if tenants == nil || clusters == nil || semantic == nil || platform == nil {
		return nil, errors.New("featureflags: semantic handler dependencies are required")
	}
	return &SemanticHandler{
		legacy:  NewHandler(svc, resolver, tenants, clusters, platform, envOverrides),
		tenants: tenants, clusters: clusters, semantic: semantic, platform: platform,
	}, nil
}

func (h *SemanticHandler) authorizePlatform(ctx context.Context) (string, error) {
	id := httpserver.IdentityFromContext(ctx)
	if id == nil {
		return "", huma.Error401Unauthorized("unauthenticated")
	}
	allowed, err := h.platform.Check(ctx, authz.UserObject(id.Subject), authz.RelationOrgCreator, authz.ObjectPlatform)
	if err != nil {
		return "", err
	}
	if !allowed {
		return "", huma.Error403Forbidden("platform feature flags require the platform org_creator permission")
	}
	return id.Subject, nil
}

func (h *SemanticHandler) authorizeCluster(ctx context.Context, slug, clusterID string, action authz.Action) (*types.Organization, *authn.Identity, error) {
	org, id, err := orgauth.AuthorizeSemantic(ctx, h.tenants, h.semantic, slug, "organization.read")
	if err != nil {
		return nil, nil, err
	}
	cluster, err := h.clusters.GetCluster(ctx, clusterID)
	if err != nil || cluster.OrgID != org.ID {
		return nil, nil, huma.Error404NotFound("cluster not found")
	}
	resource, err := iam.StructuralResourceRef(org.ID, "cluster", cluster.ID)
	if err != nil {
		return nil, nil, err
	}
	allowed, err := h.semantic.Check(ctx, authz.CheckRequest{
		OrgID: authz.OrgID(org.ID), Subject: authz.Subject{OrgID: authz.OrgID(org.ID), UserID: id.Subject}, Action: action, Resource: resource,
	})
	if err != nil {
		return nil, nil, err
	}
	if !allowed {
		return nil, nil, huma.Error403Forbidden("insufficient permissions")
	}
	return org, id, nil
}
