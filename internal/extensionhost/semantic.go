package extensionhost

import (
	"context"
	"errors"
	"fmt"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/orgauth"
	"github.com/7K-Inari/inari-server/internal/types"
)

const (
	semanticExtensionDefaultLimit = 50
	semanticExtensionMaxLimit     = 100
)

// SemanticService applies typed checks to current extension rows.
type SemanticService struct {
	svc        *Service
	authorizer authz.SemanticAuthorizer
}

func NewSemanticService(svc *Service, authorizer authz.SemanticAuthorizer) (*SemanticService, error) {
	if svc == nil || svc.db == nil || svc.store == nil || authorizer == nil {
		return nil, errors.New("extensionhost: semantic service dependencies are required")
	}
	return &SemanticService{svc: svc, authorizer: authorizer}, nil
}

type SemanticListOptions struct {
	UIOnly bool
	Action authz.Action
	Limit  int
	Cursor string
}

type SemanticListPage struct {
	Extensions []types.Extension
	NextCursor string
}

func (s *SemanticService) CheckExtension(ctx context.Context, subject authz.Subject, orgID, extensionID string, action authz.Action) (*types.Extension, error) {
	if subject.OrgID != authz.OrgID(orgID) || orgID == "" {
		return nil, ErrNotFound
	}
	extension, err := s.svc.Get(ctx, orgID, extensionID)
	if err != nil {
		return nil, err
	}
	resource, err := iam.StructuralResourceRef(orgID, "extension", extension.ID)
	if err != nil {
		return nil, err
	}
	allowed, err := s.authorizer.Check(ctx, authz.CheckRequest{OrgID: authz.OrgID(orgID), Subject: subject, Action: action, Resource: resource})
	if err != nil {
		return nil, fmt.Errorf("extensionhost: semantic extension check: %w", err)
	}
	if !allowed {
		return nil, ErrNotFound
	}
	return extension, nil
}

func (s *SemanticService) CheckOrganization(ctx context.Context, subject authz.Subject, orgID string, action authz.Action) error {
	request, err := orgauth.OrganizationCheckRequest(orgID, subject.UserID, action)
	if err != nil {
		return err
	}
	allowed, err := s.authorizer.Check(ctx, request)
	if err != nil {
		return err
	}
	if !allowed {
		return ErrNotFound
	}
	return nil
}

func (s *SemanticService) List(ctx context.Context, subject authz.Subject, orgID string, options SemanticListOptions) (*SemanticListPage, error) {
	if subject.OrgID != authz.OrgID(orgID) {
		return nil, errors.New("extensionhost: semantic subject organization mismatch")
	}
	if options.Limit == 0 {
		options.Limit = semanticExtensionDefaultLimit
	}
	if options.Action == "" {
		options.Action = "extensions.extensions.read"
	}
	candidates, next, err := s.svc.store.listSemanticCandidates(ctx, s.svc.db.Pool, orgID, options.UIOnly, options.Limit, options.Cursor)
	if err != nil {
		return nil, err
	}
	page := &SemanticListPage{Extensions: []types.Extension{}, NextCursor: next}
	if len(candidates) == 0 {
		return page, nil
	}
	refs := make([]authz.ResourceRef, len(candidates))
	for i := range candidates {
		if candidates[i].OrgID != orgID {
			return nil, errors.New("extensionhost: candidate organization mismatch")
		}
		refs[i], err = iam.StructuralResourceRef(orgID, "extension", candidates[i].ID)
		if err != nil {
			return nil, err
		}
	}
	decisions, err := s.authorizer.BatchCheck(ctx, authz.BatchCheckRequest{
		OrgID: authz.OrgID(orgID), Subject: subject, Action: options.Action, ResourceKind: "extension", Candidates: refs,
	})
	if err != nil {
		return nil, err
	}
	if len(decisions) != len(candidates) {
		return nil, errors.New("extensionhost: semantic BatchCheck returned an incomplete page")
	}
	for i, decision := range decisions {
		if decision.Resource != refs[i] {
			return nil, errors.New("extensionhost: semantic BatchCheck changed candidate ordering")
		}
		if decision.Allowed {
			page.Extensions = append(page.Extensions, candidates[i])
		}
	}
	return page, nil
}
