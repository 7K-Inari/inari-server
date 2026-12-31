package gitrepos

import (
	"context"
	"errors"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/orgauth"
	"github.com/7K-Inari/inari-server/internal/types"
)

const (
	semanticGitRepoDefaultLimit = 50
	semanticGitRepoMaxLimit     = 100
)

// SemanticHandler applies organization and team ownership without synthetic repo objects.
type SemanticHandler struct {
	svc        *Service
	tenants    TenantTeamResolver
	authorizer authz.SemanticAuthorizer
}

func NewSemanticHandler(svc *Service, tenants TenantTeamResolver, authorizer authz.SemanticAuthorizer, registrationOnly ...bool) (*SemanticHandler, error) {
	if len(registrationOnly) > 1 {
		return nil, errors.New("gitrepos: invalid registration mode")
	}
	if len(registrationOnly) == 1 && registrationOnly[0] {
		return &SemanticHandler{}, nil
	}
	if svc == nil || tenants == nil || authorizer == nil {
		return nil, errors.New("gitrepos: semantic handler dependencies are required")
	}
	return &SemanticHandler{svc: svc, tenants: tenants, authorizer: authorizer}, nil
}

func (h *SemanticHandler) authorize(ctx context.Context, slug string, action authz.Action) (*types.Organization, *authn.Identity, error) {
	return orgauth.AuthorizeSemantic(ctx, h.tenants, h.authorizer, slug, action)
}

func (h *SemanticHandler) checkOrganization(ctx context.Context, id *authn.Identity, orgID string, action authz.Action) (bool, error) {
	request, err := orgauth.OrganizationCheckRequest(orgID, id.Subject, action)
	if err != nil {
		return false, err
	}
	return h.authorizer.Check(ctx, request)
}

func (h *SemanticHandler) callerTeams(ctx context.Context, id *authn.Identity, orgID string) ([]string, error) {
	teams, err := h.tenants.ListTeams(ctx, orgID)
	if err != nil {
		return nil, err
	}
	return authn.CallerTeamIDs(id, teams), nil
}

func (h *SemanticHandler) canSeeRepo(repo *types.TenantGitRepo, callerTeams []string, privileged bool) bool {
	if privileged || repo.Scope == types.GitRepoScopePlatform {
		return true
	}
	for _, team := range callerTeams {
		if team == repo.TeamID {
			return true
		}
	}
	return false
}
