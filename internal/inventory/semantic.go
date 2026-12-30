package inventory

import (
	"context"
	"errors"
	"fmt"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/types"
)

// SemanticService applies typed ModelV2 authorization to current inventory rows.
type SemanticService struct {
	svc        *Service
	authorizer authz.SemanticAuthorizer
}

func NewSemanticService(svc *Service, authorizer authz.SemanticAuthorizer) (*SemanticService, error) {
	if svc == nil || svc.db == nil || svc.store == nil {
		return nil, errors.New("inventory: semantic service dependencies are required")
	}
	if authorizer == nil {
		return nil, errors.New("inventory: semantic authorizer is required")
	}
	return &SemanticService{svc: svc, authorizer: authorizer}, nil
}

// SemanticListOptions bounds one SQL candidate page before authorization.
type SemanticListOptions struct {
	Filters ListFilters
	Limit   int
	Cursor  string
}

// SemanticListPage is an authorized subset; NextCursor follows SQL candidates.
type SemanticListPage struct {
	Instances  []InstanceView
	NextCursor string
}

func (s *SemanticService) Get(ctx context.Context, subject authz.Subject, orgID, instanceID string) (*InstanceView, error) {
	if subject.OrgID != authz.OrgID(orgID) {
		return nil, ErrInstanceNotFound
	}
	instance, err := s.svc.store.Get(ctx, s.svc.db.Pool, instanceID)
	if err != nil {
		return nil, err
	}
	if instance.OrgID != orgID {
		return nil, ErrInstanceNotFound
	}
	resource, err := iam.StructuralResourceRef(orgID, "resource_instance", instance.ID)
	if err != nil {
		return nil, err
	}
	allowed, err := s.authorizer.Check(ctx, authz.CheckRequest{
		OrgID: authz.OrgID(orgID), Subject: subject, Action: "resource_instances.read", Resource: resource,
	})
	if err != nil {
		return nil, fmt.Errorf("inventory: semantic instance check: %w", err)
	}
	if !allowed {
		return nil, ErrInstanceNotFound
	}
	return s.svc.withBadge(ctx, instance)
}

func (s *SemanticService) List(ctx context.Context, subject authz.Subject, orgID string, options SemanticListOptions) (*SemanticListPage, error) {
	if subject.OrgID != authz.OrgID(orgID) {
		return nil, errors.New("inventory: semantic subject organization mismatch")
	}
	if options.Limit == 0 {
		options.Limit = semanticInventoryDefaultLimit
	}
	candidates, next, err := s.svc.store.ListSemanticCandidates(ctx, s.svc.db.Pool, orgID, options.Filters, options.Limit, options.Cursor)
	if err != nil {
		return nil, err
	}
	page := &SemanticListPage{Instances: []InstanceView{}, NextCursor: next}
	if len(candidates) == 0 {
		return page, nil
	}
	refs := make([]authz.ResourceRef, len(candidates))
	for i := range candidates {
		if candidates[i].OrgID != orgID {
			return nil, errors.New("inventory: candidate organization mismatch")
		}
		refs[i], err = iam.StructuralResourceRef(orgID, "resource_instance", candidates[i].ID)
		if err != nil {
			return nil, err
		}
	}
	decisions, err := s.authorizer.BatchCheck(ctx, authz.BatchCheckRequest{
		OrgID: authz.OrgID(orgID), Subject: subject, Action: "resource_instances.read", ResourceKind: "resource_instance", Candidates: refs,
	})
	if err != nil {
		return nil, fmt.Errorf("inventory: semantic candidate BatchCheck: %w", err)
	}
	if len(decisions) != len(candidates) {
		return nil, errors.New("inventory: semantic BatchCheck returned an incomplete page")
	}
	allowed := make([]types.ResourceInstance, 0, len(candidates))
	for i, decision := range decisions {
		if decision.Resource != refs[i] {
			return nil, errors.New("inventory: semantic BatchCheck changed candidate ordering")
		}
		if decision.Allowed {
			allowed = append(allowed, candidates[i])
		}
	}
	page.Instances, err = s.svc.withBadges(ctx, allowed)
	if err != nil {
		return nil, err
	}
	return page, nil
}
