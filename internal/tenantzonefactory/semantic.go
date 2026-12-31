package tenantzonefactory

import (
	"context"
	"errors"
	"fmt"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/types"
)

const (
	semanticZoneDefaultLimit = 50
	semanticZoneMaxLimit     = 100
)

// SemanticService applies typed checks to owner-org tenant zones.
type SemanticService struct {
	svc        *Service
	authorizer authz.SemanticAuthorizer
}

func NewSemanticService(svc *Service, authorizer authz.SemanticAuthorizer) (*SemanticService, error) {
	if svc == nil || svc.db == nil || svc.store == nil || authorizer == nil {
		return nil, errors.New("tenantzonefactory: semantic service dependencies are required")
	}
	return &SemanticService{svc: svc, authorizer: authorizer}, nil
}

type SemanticListOptions struct {
	Limit  int
	Cursor string
}

type SemanticListPage struct {
	Zones      []types.TenantZone
	NextCursor string
}

func (s *SemanticService) CheckZone(ctx context.Context, subject authz.Subject, orgID, zoneID string, action authz.Action) (*types.TenantZone, error) {
	if subject.OrgID != authz.OrgID(orgID) {
		return nil, ErrZoneNotFound
	}
	zone, err := s.svc.store.GetZone(ctx, s.svc.db.Pool, zoneID)
	if err != nil {
		return nil, err
	}
	if zone.OwnerOrgID != orgID {
		return nil, ErrZoneNotFound
	}
	resource, err := iam.StructuralResourceRef(orgID, "tenant_zone", zone.ID)
	if err != nil {
		return nil, err
	}
	allowed, err := s.authorizer.Check(ctx, authz.CheckRequest{OrgID: authz.OrgID(orgID), Subject: subject, Action: action, Resource: resource})
	if err != nil {
		return nil, fmt.Errorf("tenantzonefactory: semantic zone check: %w", err)
	}
	if !allowed {
		return nil, ErrZoneNotFound
	}
	return zone, nil
}

func (s *SemanticService) List(ctx context.Context, subject authz.Subject, orgID string, options SemanticListOptions) (*SemanticListPage, error) {
	if subject.OrgID != authz.OrgID(orgID) {
		return nil, errors.New("tenantzonefactory: semantic subject organization mismatch")
	}
	if options.Limit == 0 {
		options.Limit = semanticZoneDefaultLimit
	}
	candidates, next, err := s.svc.store.ListSemanticCandidates(ctx, s.svc.db.Pool, orgID, options.Limit, options.Cursor)
	if err != nil {
		return nil, err
	}
	page := &SemanticListPage{Zones: []types.TenantZone{}, NextCursor: next}
	if len(candidates) == 0 {
		return page, nil
	}
	refs := make([]authz.ResourceRef, len(candidates))
	for i := range candidates {
		if candidates[i].OwnerOrgID != orgID {
			return nil, errors.New("tenantzonefactory: candidate owner organization mismatch")
		}
		refs[i], err = iam.StructuralResourceRef(orgID, "tenant_zone", candidates[i].ID)
		if err != nil {
			return nil, err
		}
	}
	decisions, err := s.authorizer.BatchCheck(ctx, authz.BatchCheckRequest{
		OrgID: authz.OrgID(orgID), Subject: subject, Action: "zones.zones.read", ResourceKind: "tenant_zone", Candidates: refs,
	})
	if err != nil {
		return nil, fmt.Errorf("tenantzonefactory: semantic candidate BatchCheck: %w", err)
	}
	if len(decisions) != len(candidates) {
		return nil, errors.New("tenantzonefactory: semantic BatchCheck returned an incomplete page")
	}
	for i, decision := range decisions {
		if decision.Resource != refs[i] {
			return nil, errors.New("tenantzonefactory: semantic BatchCheck changed candidate ordering")
		}
		if decision.Allowed {
			page.Zones = append(page.Zones, candidates[i])
		}
	}
	return page, nil
}
