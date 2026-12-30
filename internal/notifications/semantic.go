package notifications

import (
	"context"
	"errors"
	"fmt"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/types"
)

const (
	semanticNotificationDefaultLimit = 50
	semanticNotificationMaxLimit     = 100
)

// SemanticService applies typed checks to current notification endpoints.
type SemanticService struct {
	svc        *Service
	authorizer authz.SemanticAuthorizer
}

func NewSemanticService(svc *Service, authorizer authz.SemanticAuthorizer) (*SemanticService, error) {
	if svc == nil || svc.db == nil || svc.store == nil || authorizer == nil {
		return nil, errors.New("notifications: semantic service dependencies are required")
	}
	return &SemanticService{svc: svc, authorizer: authorizer}, nil
}

type SemanticListOptions struct {
	Limit  int
	Cursor string
}

type SemanticListPage struct {
	Endpoints  []types.NotificationEndpoint
	NextCursor string
}

func (s *SemanticService) CheckEndpoint(ctx context.Context, subject authz.Subject, orgID, endpointID string, action authz.Action) (*types.NotificationEndpoint, error) {
	if subject.OrgID != authz.OrgID(orgID) {
		return nil, ErrEndpointNotFound
	}
	endpoint, err := s.svc.GetEndpoint(ctx, orgID, endpointID)
	if err != nil {
		return nil, err
	}
	resource, err := iam.StructuralResourceRef(orgID, "notification_endpoint", endpoint.ID)
	if err != nil {
		return nil, err
	}
	allowed, err := s.authorizer.Check(ctx, authz.CheckRequest{OrgID: authz.OrgID(orgID), Subject: subject, Action: action, Resource: resource})
	if err != nil {
		return nil, fmt.Errorf("notifications: semantic endpoint check: %w", err)
	}
	if !allowed {
		return nil, ErrEndpointNotFound
	}
	return endpoint, nil
}

func (s *SemanticService) List(ctx context.Context, subject authz.Subject, orgID string, options SemanticListOptions) (*SemanticListPage, error) {
	if subject.OrgID != authz.OrgID(orgID) {
		return nil, errors.New("notifications: semantic subject organization mismatch")
	}
	if options.Limit == 0 {
		options.Limit = semanticNotificationDefaultLimit
	}
	candidates, next, err := s.svc.store.ListSemanticCandidates(ctx, s.svc.db.Pool, orgID, options.Limit, options.Cursor)
	if err != nil {
		return nil, err
	}
	page := &SemanticListPage{Endpoints: []types.NotificationEndpoint{}, NextCursor: next}
	if len(candidates) == 0 {
		return page, nil
	}
	refs := make([]authz.ResourceRef, len(candidates))
	for i := range candidates {
		if candidates[i].OrgID != orgID {
			return nil, errors.New("notifications: candidate organization mismatch")
		}
		refs[i], err = iam.StructuralResourceRef(orgID, "notification_endpoint", candidates[i].ID)
		if err != nil {
			return nil, err
		}
	}
	decisions, err := s.authorizer.BatchCheck(ctx, authz.BatchCheckRequest{
		OrgID: authz.OrgID(orgID), Subject: subject, Action: "notifications.endpoints.read", ResourceKind: "notification_endpoint", Candidates: refs,
	})
	if err != nil {
		return nil, fmt.Errorf("notifications: semantic candidate BatchCheck: %w", err)
	}
	if len(decisions) != len(candidates) {
		return nil, errors.New("notifications: semantic BatchCheck returned an incomplete page")
	}
	for i, decision := range decisions {
		if decision.Resource != refs[i] {
			return nil, errors.New("notifications: semantic BatchCheck changed candidate ordering")
		}
		if decision.Allowed {
			page.Endpoints = append(page.Endpoints, candidates[i])
		}
	}
	return page, nil
}
