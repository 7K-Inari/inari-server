package auditapi

import (
	"context"
	"errors"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/orgauth"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/types"
	"github.com/danielgtaylor/huma/v2"
)

// SemanticHandler applies org-level audit read/export without per-row FGA state.
type SemanticHandler struct {
	legacy     *Handler
	tenants    TenantResolver
	authorizer authz.SemanticAuthorizer
}

func NewSemanticHandler(database *db.DB, store *audit.Store, tenants TenantResolver, authorizer authz.SemanticAuthorizer, registrationOnly ...bool) (*SemanticHandler, error) {
	if len(registrationOnly) > 1 {
		return nil, errors.New("auditapi: invalid registration mode")
	}
	if len(registrationOnly) == 1 && registrationOnly[0] {
		return &SemanticHandler{legacy: NewHandler(database, store, tenants, nil)}, nil
	}
	if tenants == nil || authorizer == nil {
		return nil, errors.New("auditapi: semantic handler dependencies are required")
	}
	return &SemanticHandler{legacy: NewHandler(database, store, tenants, nil), tenants: tenants, authorizer: authorizer}, nil
}

func (h *SemanticHandler) WithAuditServiceIdentities(identities map[string]string) *SemanticHandler {
	h.legacy.WithAuditServiceIdentities(identities)
	return h
}

func (h *SemanticHandler) authorizeOrg(ctx context.Context, slug string, action authz.Action) (*types.Organization, *authn.Identity, error) {
	id := httpserver.IdentityFromContext(ctx)
	if id == nil {
		return nil, nil, huma.Error401Unauthorized("unauthenticated")
	}
	if _, configured := h.legacy.auditServiceIdentities[id.AuthorizedParty]; configured {
		if _, err := h.legacy.authorizeAuditService(ctx); err != nil {
			return nil, nil, err
		}
		org, err := h.tenants.GetTenant(ctx, slug)
		if errors.Is(err, tenancy.ErrOrgNotFound) {
			return nil, nil, huma.Error404NotFound("organization not found")
		}
		return org, id, err
	}
	return orgauth.AuthorizeSemantic(ctx, h.tenants, h.authorizer, slug, action)
}
