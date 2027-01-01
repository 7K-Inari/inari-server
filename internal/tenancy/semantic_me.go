package tenancy

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/iam"
)

const (
	semanticEffectivePageSize = 200
	semanticEffectiveMax      = 10000
)

// SemanticEffectiveAccess is implemented by iam.Service. It deliberately
// replaces the legacy membership-to-role-name resolver.
type SemanticEffectiveAccess interface {
	EffectiveAccess(ctx context.Context, actor iam.Actor, request iam.EffectiveRequest) (iam.EffectivePage, error)
}

// NewSemanticMeHandler constructs the unregistered EffectiveAccess-based /me adapter.
func NewSemanticMeHandler(platform authz.Authorizer, tenants MeTenantResolver, effective SemanticEffectiveAccess, registrationOnly ...bool) (*MeHandler, error) {
	if len(registrationOnly) > 1 {
		return nil, errors.New("tenancy: invalid registration mode")
	}
	if len(registrationOnly) == 1 && registrationOnly[0] {
		return &MeHandler{}, nil
	}
	if platform == nil || tenants == nil || effective == nil {
		return nil, errors.New("tenancy: semantic me handler dependencies are required")
	}
	return &MeHandler{authz: platform, tenants: tenants, semantic: effective}, nil
}

func (h *MeHandler) populateSemanticPermissions(ctx context.Context, id *authn.Identity, out *myPermissionsOutput) error {
	if id == nil {
		return huma.Error401Unauthorized("unauthenticated")
	}
	if out == nil {
		return errors.New("tenancy: semantic permissions output is required")
	}
	if len(id.Organizations) == 0 {
		return nil
	}
	if out.Body.Roles == nil {
		out.Body.Roles = map[string][]string{}
	}
	if out.Body.Tenants == nil {
		out.Body.Tenants = map[string]TenantCapabilities{}
	}
	for _, slug := range id.Organizations {
		roles, capabilities, err := h.effectiveAccessSemantic(ctx, id.Subject, slug)
		if errors.Is(err, ErrOrgNotFound) || errors.Is(err, iam.ErrPermissionDenied) {
			continue
		}
		if err != nil {
			return err
		}
		if len(roles) > 0 {
			out.Body.Roles[slug] = roles
			out.Body.Tenants[slug] = capabilities
		}
	}
	return nil
}

func (h *MeHandler) effectiveAccessSemantic(ctx context.Context, subject, slug string) ([]string, TenantCapabilities, error) {
	var capabilities TenantCapabilities
	if h == nil || h.tenants == nil || h.semantic == nil {
		return nil, capabilities, errors.New("tenancy: semantic effective access is not configured")
	}
	org, err := h.tenants.GetTenant(ctx, slug)
	if err != nil {
		return nil, capabilities, err
	}
	roleSet := map[string]struct{}{}
	after := ""
	seenAfter := map[string]struct{}{}
	processed := 0
	for {
		if _, duplicate := seenAfter[after]; duplicate {
			return nil, capabilities, errors.New("tenancy: EffectiveAccess cursor repeated")
		}
		seenAfter[after] = struct{}{}
		page, err := h.semantic.EffectiveAccess(ctx, iam.Actor{UserID: subject}, iam.EffectiveRequest{OrgID: org.ID, Limit: semanticEffectivePageSize, After: after})
		if err != nil {
			return nil, capabilities, err
		}
		for _, entry := range page.Entries {
			processed++
			if processed > semanticEffectiveMax {
				return nil, capabilities, fmt.Errorf("tenancy: EffectiveAccess entries exceed %d", semanticEffectiveMax)
			}
			if !entry.Explanation.Allowed {
				continue
			}
			for _, provenance := range entry.Explanation.IdentityAllows {
				if provenance.Chain.Role != "" {
					roleSet[provenance.Chain.Role] = struct{}{}
				}
			}
			switch entry.Action {
			case "resource_instances.create":
				capabilities.CanDeploy = true
			case "organization.members.manage":
				capabilities.CanManageMembers = true
			case "organization.teams.manage":
				capabilities.CanManageTeams = true
			case "iam.apply":
				capabilities.CanManageRbac = true
			case "analytics.read":
				capabilities.CanViewAdoption = true
			case "analytics.rice.draft":
				capabilities.CanDraftRice = true
			case "analytics.rice.finalize":
				capabilities.CanManageRice = true
			}
		}
		if page.NextCursor == "" {
			break
		}
		after = page.NextCursor
	}
	roles := make([]string, 0, len(roleSet))
	for role := range roleSet {
		roles = append(roles, role)
	}
	sort.Strings(roles)
	return roles, capabilities, nil
}
