package usergit

import (
	"context"
	"errors"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/orgauth"
	"github.com/7K-Inari/inari-server/internal/types"
)

// SemanticHandler applies organization.read while retaining self-only Git connections.
type SemanticHandler struct {
	svc        *Service
	tenants    TenantResolver
	authorizer authz.SemanticAuthorizer
	legacy     *Handler
}

func NewSemanticHandler(svc *Service, tenants TenantResolver, authorizer authz.SemanticAuthorizer, registrationOnly ...bool) (*SemanticHandler, error) {
	if len(registrationOnly) > 1 {
		return nil, errors.New("usergit: invalid registration mode")
	}
	if len(registrationOnly) == 1 && registrationOnly[0] {
		return &SemanticHandler{legacy: NewHandler(svc, tenants, nil)}, nil
	}
	if tenants == nil || authorizer == nil {
		return nil, errors.New("usergit: semantic handler dependencies are required")
	}
	return &SemanticHandler{svc: svc, tenants: tenants, authorizer: authorizer, legacy: NewHandler(svc, tenants, nil)}, nil
}

func (h *SemanticHandler) authorize(ctx context.Context, slug string) (*types.Organization, *authn.Identity, error) {
	return orgauth.AuthorizeSemantic(ctx, h.tenants, h.authorizer, slug, "organization.read")
}
