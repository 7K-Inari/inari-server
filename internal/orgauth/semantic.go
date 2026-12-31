package orgauth

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/types"
)

// SemanticResolver resolves organization-scoped HTTP inputs into typed semantic
// authorization requests. It is not registered by the V1 runtime.
type SemanticResolver struct {
	tenants TenantResolver
	authz   authz.SemanticAuthorizer
}

func NewSemanticResolver(tenants TenantResolver, az authz.SemanticAuthorizer) (*SemanticResolver, error) {
	if tenants == nil {
		return nil, errors.New("orgauth: semantic tenant resolver is required")
	}
	if az == nil {
		return nil, errors.New("orgauth: semantic authorizer is required")
	}
	return &SemanticResolver{tenants: tenants, authz: az}, nil
}

// OrganizationResource returns the canonical organization resource for orgID.
func OrganizationResource(orgID string) (authz.ResourceRef, error) {
	ref := authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: "organization", ID: strings.TrimPrefix(orgID, "org:")}
	if _, err := ref.OpenFGAObject(); err != nil {
		return authz.ResourceRef{}, fmt.Errorf("orgauth: invalid organization resource: %w", err)
	}
	return ref, nil
}

// OrganizationCheckRequest translates canonical domain identifiers into one
// typed organization decision without accepting a raw OpenFGA object.
func OrganizationCheckRequest(orgID, subject string, action authz.Action) (authz.CheckRequest, error) {
	resource, err := OrganizationResource(orgID)
	if err != nil {
		return authz.CheckRequest{}, err
	}
	request := authz.CheckRequest{
		OrgID:    authz.OrgID(orgID),
		Subject:  authz.Subject{OrgID: authz.OrgID(orgID), UserID: subject},
		Action:   action,
		Resource: resource,
	}
	if _, err := request.Subject.OpenFGAUser(); err != nil {
		return authz.CheckRequest{}, fmt.Errorf("orgauth: invalid organization subject: %w", err)
	}
	if _, err := authz.CanonicalActionRegistry().IdentityRelation(string(action), resource.Kind); err != nil {
		return authz.CheckRequest{}, fmt.Errorf("orgauth: invalid organization action: %w", err)
	}
	return request, nil
}

// Authorize enforces the caller claim, resolves slug, and checks action on the
// canonical organization through ModelV2 semantic authorization.
func (r *SemanticResolver) Authorize(ctx context.Context, slug string, action authz.Action) (*types.Organization, *authn.Identity, error) {
	id := httpserver.IdentityFromContext(ctx)
	if id == nil {
		return nil, nil, huma.Error401Unauthorized("unauthenticated")
	}
	if !id.MemberOf(slug) {
		return nil, nil, huma.Error403Forbidden("not a member of this organization")
	}
	if r == nil || r.tenants == nil || r.authz == nil {
		return nil, nil, errors.New("orgauth: semantic resolver is not configured")
	}
	org, err := r.tenants.GetTenant(ctx, slug)
	if errors.Is(err, tenancy.ErrOrgNotFound) {
		return nil, nil, huma.Error404NotFound("organization not found")
	}
	if err != nil {
		return nil, nil, err
	}
	request, err := OrganizationCheckRequest(org.ID, id.Subject, action)
	if err != nil {
		return nil, nil, err
	}
	allowed, err := r.authz.Check(ctx, request)
	if err != nil {
		return nil, nil, err
	}
	if !allowed {
		return nil, nil, huma.Error403Forbidden("insufficient permissions")
	}
	return org, id, nil
}

// AuthorizeSemantic is the function-form shared contract for domain handlers.
func AuthorizeSemantic(ctx context.Context, tenants TenantResolver, az authz.SemanticAuthorizer, slug string, action authz.Action) (*types.Organization, *authn.Identity, error) {
	resolver, err := NewSemanticResolver(tenants, az)
	if err != nil {
		return nil, nil, err
	}
	return resolver.Authorize(ctx, slug, action)
}
