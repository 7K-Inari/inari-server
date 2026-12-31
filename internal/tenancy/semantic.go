package tenancy

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/types"
)

const (
	semanticOrganizationPageSize = 100
	semanticOrganizationMax      = 10000
)

// SemanticTenantResolver is the canonical slug resolver used by semantic
// tenancy access. *Service satisfies it without introducing an orgauth cycle.
type SemanticTenantResolver interface {
	GetTenant(ctx context.Context, slug string) (*types.Organization, error)
}

type organizationCandidatePage struct {
	Organizations []types.Organization
	NextAfter     string
}

type organizationCandidateLister func(ctx context.Context, userID, after string, limit int) (organizationCandidatePage, error)

// semanticTenancyAccess is selected only by the unregistered semantic handler
// constructor. Every method uses canonical actions and same-org typed requests.
type semanticTenancyAccess struct {
	tenants    SemanticTenantResolver
	authz      authz.SemanticAuthorizer
	candidates organizationCandidateLister
}

func semanticOrganizationRequest(orgID, subject string, action authz.Action) (authz.CheckRequest, error) {
	resource := authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: "organization", ID: strings.TrimPrefix(orgID, "org:")}
	if _, err := resource.OpenFGAObject(); err != nil {
		return authz.CheckRequest{}, fmt.Errorf("tenancy: invalid organization resource: %w", err)
	}
	request := authz.CheckRequest{OrgID: authz.OrgID(orgID), Subject: authz.Subject{OrgID: authz.OrgID(orgID), UserID: subject}, Action: action, Resource: resource}
	if _, err := request.Subject.OpenFGAUser(); err != nil {
		return authz.CheckRequest{}, fmt.Errorf("tenancy: invalid organization subject: %w", err)
	}
	if _, err := authz.CanonicalActionRegistry().IdentityRelation(string(action), resource.Kind); err != nil {
		return authz.CheckRequest{}, fmt.Errorf("tenancy: invalid organization action: %w", err)
	}
	return request, nil
}

func (a *semanticTenancyAccess) authorize(ctx context.Context, slug string, action authz.Action) (*types.Organization, *authn.Identity, error) {
	id := httpserver.IdentityFromContext(ctx)
	if id == nil {
		return nil, nil, huma.Error401Unauthorized("unauthenticated")
	}
	if !id.MemberOf(slug) {
		return nil, nil, huma.Error403Forbidden("not a member of this organization")
	}
	if a == nil || a.tenants == nil || a.authz == nil {
		return nil, nil, errors.New("tenancy: semantic access is not configured")
	}
	org, err := a.tenants.GetTenant(ctx, slug)
	if errors.Is(err, ErrOrgNotFound) {
		return nil, nil, huma.Error404NotFound("organization not found")
	}
	if err != nil {
		return nil, nil, err
	}
	request, err := semanticOrganizationRequest(org.ID, id.Subject, action)
	if err != nil {
		return nil, nil, err
	}
	allowed, err := a.authz.Check(ctx, request)
	if err != nil {
		return nil, nil, err
	}
	if !allowed {
		return nil, nil, huma.Error403Forbidden("insufficient permissions")
	}
	return org, id, nil
}

func (a *semanticTenancyAccess) Read(ctx context.Context, slug string) (*types.Organization, *authn.Identity, error) {
	return a.authorize(ctx, slug, "organization.read")
}

func (a *semanticTenancyAccess) Admin(ctx context.Context, slug string) (*types.Organization, *authn.Identity, error) {
	return a.authorize(ctx, slug, "organization.admin")
}

func (a *semanticTenancyAccess) WriteSettings(ctx context.Context, slug string) (*types.Organization, *authn.Identity, error) {
	return a.authorize(ctx, slug, "organization.settings.write")
}

func (a *semanticTenancyAccess) ManageMembers(ctx context.Context, slug string) (*types.Organization, *authn.Identity, error) {
	return a.authorize(ctx, slug, "organization.members.manage")
}

func (a *semanticTenancyAccess) ManageTeams(ctx context.Context, slug string) (*types.Organization, *authn.Identity, error) {
	return a.authorize(ctx, slug, "organization.teams.manage")
}

func (a *semanticTenancyAccess) ManageIdentity(ctx context.Context, slug string) (*types.Organization, *authn.Identity, error) {
	return a.authorize(ctx, slug, "organization.identity.manage")
}

func (a *semanticTenancyAccess) List(ctx context.Context, id *authn.Identity) ([]types.Organization, error) {
	if id == nil {
		return nil, huma.Error401Unauthorized("unauthenticated")
	}
	if a == nil || a.authz == nil || a.candidates == nil {
		return nil, errors.New("tenancy: semantic organization candidates are not configured")
	}
	out := make([]types.Organization, 0)
	after := ""
	seenAfter := map[string]struct{}{}
	processed := 0
	for {
		if _, duplicate := seenAfter[after]; duplicate {
			return nil, errors.New("tenancy: organization candidate cursor repeated")
		}
		seenAfter[after] = struct{}{}
		page, err := a.candidates(ctx, id.Subject, after, semanticOrganizationPageSize)
		if err != nil {
			return nil, err
		}
		if len(page.Organizations) > semanticOrganizationPageSize {
			return nil, fmt.Errorf("tenancy: organization candidate page exceeds %d", semanticOrganizationPageSize)
		}
		for _, org := range page.Organizations {
			processed++
			if processed > semanticOrganizationMax {
				return nil, fmt.Errorf("tenancy: organization candidates exceed %d", semanticOrganizationMax)
			}
			if !id.MemberOf(org.Slug) {
				continue
			}
			request, err := semanticOrganizationRequest(org.ID, id.Subject, "organization.read")
			if err != nil {
				return nil, err
			}
			allowed, err := a.authz.Check(ctx, request)
			if err != nil {
				return nil, err
			}
			if allowed {
				out = append(out, org)
			}
		}
		if page.NextAfter == "" {
			return out, nil
		}
		after = page.NextAfter
	}
}

// EnsurePureTeam is the role-free handoff for the scaffold consumer. It never
// mutates IAM Roles or RoleBindings and retains only existing V1 storage compatibility.
func (s *Service) EnsurePureTeam(ctx context.Context, actor, slug, name string) (*types.Team, error) {
	org, err := s.store.GetOrganizationBySlug(ctx, s.db.Pool, slug)
	if err != nil {
		return nil, err
	}
	team, err := s.store.GetTeamByName(ctx, s.db.Pool, org.ID, name)
	if err == nil {
		return team, nil
	}
	if !errors.Is(err, ErrTeamNotFound) {
		return nil, err
	}
	team, err = s.CreatePureTeam(ctx, actor, slug, name)
	if errors.Is(err, ErrTeamNameTaken) {
		return s.store.GetTeamByName(ctx, s.db.Pool, org.ID, name)
	}
	return team, err
}
