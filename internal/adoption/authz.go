package adoption

import (
	"context"
	"errors"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/types"
)

type TenantResolver interface {
	GetTenant(ctx context.Context, slug string) (*types.Organization, error)
}

type Authorization struct {
	Tenants  TenantResolver
	Semantic authz.SemanticAuthorizer
	Platform authz.Authorizer
}

func (a Authorization) AuthorizeOrganization(ctx context.Context, slug, action string) (*types.Organization, *authn.Identity, error) {
	return a.authorizeIdentity(ctx, httpserver.IdentityFromContext(ctx), slug, action)
}

func (a Authorization) authorizeIdentity(ctx context.Context, id *authn.Identity, slug, action string) (*types.Organization, *authn.Identity, error) {
	if id == nil {
		return nil, nil, huma.Error401Unauthorized("unauthenticated")
	}
	member := id.MemberOf(slug)
	if !member {
		if _, err := a.authorizePlatformIdentity(ctx, id); err != nil {
			if !isAuthorizationDenial(err) {
				return nil, nil, err
			}
			return nil, nil, huma.Error403Forbidden("not a member of this organization")
		}
	}
	org, err := a.Tenants.GetTenant(ctx, slug)
	if errors.Is(err, tenancy.ErrOrgNotFound) {
		return nil, nil, huma.Error404NotFound("organization not found")
	}
	if err != nil {
		return nil, nil, err
	}
	if member && a.Semantic != nil {
		allowed, err := a.Semantic.Check(ctx, authz.CheckRequest{
			OrgID: authz.OrgID(org.ID), Subject: authz.Subject{OrgID: authz.OrgID(org.ID), UserID: id.Subject},
			Action: authz.Action(action), Resource: authz.ResourceRef{OrgID: authz.OrgID(org.ID), Kind: "organization", ID: strings.TrimPrefix(org.ID, "org:")},
		})
		if err != nil {
			return nil, nil, err
		}
		if allowed {
			return org, id, nil
		}
	}
	if _, err := a.authorizePlatformIdentity(ctx, id); err == nil {
		return org, id, nil
	} else if !isAuthorizationDenial(err) {
		return nil, nil, err
	}
	return nil, nil, huma.Error403Forbidden("insufficient permissions")
}

func isAuthorizationDenial(err error) bool {
	var statusErr huma.StatusError
	return errors.As(err, &statusErr) && statusErr.GetStatus() == 403
}

func (a Authorization) AuthorizePlatform(ctx context.Context) (*authn.Identity, error) {
	return a.authorizePlatformIdentity(ctx, httpserver.IdentityFromContext(ctx))
}

func (a Authorization) authorizePlatformIdentity(ctx context.Context, id *authn.Identity) (*authn.Identity, error) {
	if id == nil {
		return nil, huma.Error401Unauthorized("unauthenticated")
	}
	if a.Platform == nil {
		return nil, huma.Error403Forbidden("platform administrator permission required")
	}
	allowed, err := a.Platform.Check(ctx, authz.UserObject(id.Subject), authz.RelationOrgCreator, authz.ObjectPlatform)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, huma.Error403Forbidden("platform administrator permission required")
	}
	return id, nil
}
