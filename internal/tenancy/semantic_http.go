package tenancy

import (
	"context"
	"errors"

	"github.com/7K-Inari/inari-server/internal/authz"
)

// NewSemanticService clones a configured V1 service and selects pure IAM
// lifecycle guardrails. The input service remains on its legacy V1 path.
func NewSemanticService(svc *Service, az authz.SemanticAuthorizer) (*Service, error) {
	if svc == nil || svc.db == nil || svc.store == nil {
		return nil, errors.New("tenancy: semantic service dependencies are required")
	}
	if az == nil {
		return nil, errors.New("tenancy: semantic authorizer is required")
	}
	clone := *svc
	clone.pureIAMLifecycle = true
	return &clone, nil
}

// NewSemanticHandler constructs the unregistered ModelV2 HTTP adapter. platform
// is used only for the separate org_creator break-glass/provisioning check.
func NewSemanticHandler(svc *Service, platform authz.Authorizer, az authz.SemanticAuthorizer, registrationOnly ...bool) (*Handler, error) {
	if len(registrationOnly) > 1 {
		return nil, errors.New("tenancy: invalid registration mode")
	}
	if len(registrationOnly) == 1 && registrationOnly[0] {
		return &Handler{}, nil
	}
	if platform == nil {
		return nil, errors.New("tenancy: platform organization creator checker is required")
	}
	semanticService, err := NewSemanticService(svc, az)
	if err != nil {
		return nil, err
	}
	access := &semanticTenancyAccess{tenants: semanticService, authz: az}
	access.candidates = func(ctx context.Context, userID, after string, limit int) (organizationCandidatePage, error) {
		return semanticService.store.ListActiveOrganizationCandidates(ctx, semanticService.db.Pool, userID, after, limit)
	}
	return &Handler{svc: semanticService, authz: platform, access: access, legacyRoles: false}, nil
}
