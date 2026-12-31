package secretstores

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
	semanticSecretStoreDefaultLimit = 50
	semanticSecretStoreMaxLimit     = 100
)

// SemanticService separates org-owned exact stores from platform collection reads.
type SemanticService struct {
	svc        *Service
	authorizer authz.SemanticAuthorizer
}

func NewSemanticService(svc *Service, authorizer authz.SemanticAuthorizer) (*SemanticService, error) {
	if svc == nil || svc.db == nil || svc.store == nil || authorizer == nil {
		return nil, errors.New("secretstores: semantic service dependencies are required")
	}
	return &SemanticService{svc: svc, authorizer: authorizer}, nil
}

type SemanticListOptions struct {
	Limit  int
	Cursor string
}

type SemanticListPage struct {
	Stores     []types.SecretStore
	NextCursor string
}

func (s *SemanticService) checkOrganization(ctx context.Context, subject authz.Subject, orgID string, action authz.Action) error {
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

func (s *SemanticService) CheckStore(ctx context.Context, subject authz.Subject, orgID, name string, action authz.Action) (*types.SecretStore, error) {
	if subject.OrgID != authz.OrgID(orgID) {
		return nil, ErrNotFound
	}
	store, err := s.svc.Get(ctx, orgID, name)
	if err != nil {
		return nil, err
	}
	if store.Scope == types.SecretStoreScopePlatform {
		if err := s.checkOrganization(ctx, subject, orgID, action); err != nil {
			return nil, err
		}
		return store, nil
	}
	if store.OrgID != orgID {
		return nil, ErrNotFound
	}
	resource, err := iam.StructuralResourceRef(orgID, "secret_store", store.ID)
	if err != nil {
		return nil, err
	}
	allowed, err := s.authorizer.Check(ctx, authz.CheckRequest{OrgID: authz.OrgID(orgID), Subject: subject, Action: action, Resource: resource})
	if err != nil {
		return nil, fmt.Errorf("secretstores: semantic store check: %w", err)
	}
	if !allowed {
		return nil, ErrNotFound
	}
	return store, nil
}

func (s *SemanticService) List(ctx context.Context, subject authz.Subject, orgID string, options SemanticListOptions) (*SemanticListPage, error) {
	if subject.OrgID != authz.OrgID(orgID) {
		return nil, errors.New("secretstores: semantic subject organization mismatch")
	}
	if options.Limit == 0 {
		options.Limit = semanticSecretStoreDefaultLimit
	}
	candidates, next, err := s.svc.store.ListSemanticCandidates(ctx, s.svc.db.Pool, orgID, options.Limit, options.Cursor)
	if err != nil {
		return nil, err
	}
	page := &SemanticListPage{Stores: []types.SecretStore{}, NextCursor: next}
	if len(candidates) == 0 {
		return page, nil
	}
	owned := make([]types.SecretStore, 0, len(candidates))
	ownedIndices := []int{}
	platformAllowed := false
	for i := range candidates {
		if candidates[i].Scope == types.SecretStoreScopePlatform {
			continue
		}
		if candidates[i].OrgID != orgID {
			return nil, errors.New("secretstores: candidate organization mismatch")
		}
		owned = append(owned, candidates[i])
		ownedIndices = append(ownedIndices, i)
	}
	if len(owned) < len(candidates) {
		if err := s.checkOrganization(ctx, subject, orgID, "secret_stores.read"); err == nil {
			platformAllowed = true
		} else if !errors.Is(err, ErrNotFound) {
			return nil, err
		}
	}
	allowedOwned := map[int]bool{}
	if len(owned) > 0 {
		refs := make([]authz.ResourceRef, len(owned))
		for i := range owned {
			refs[i], err = iam.StructuralResourceRef(orgID, "secret_store", owned[i].ID)
			if err != nil {
				return nil, err
			}
		}
		decisions, err := s.authorizer.BatchCheck(ctx, authz.BatchCheckRequest{
			OrgID: authz.OrgID(orgID), Subject: subject, Action: "secret_stores.read", ResourceKind: "secret_store", Candidates: refs,
		})
		if err != nil {
			return nil, err
		}
		if len(decisions) != len(owned) {
			return nil, errors.New("secretstores: semantic BatchCheck returned an incomplete page")
		}
		for i, decision := range decisions {
			if decision.Resource != refs[i] {
				return nil, errors.New("secretstores: semantic BatchCheck changed candidate ordering")
			}
			allowedOwned[i] = decision.Allowed
		}
	}
	ownedPosition := map[int]int{}
	for i, original := range ownedIndices {
		ownedPosition[original] = i
	}
	for i, candidate := range candidates {
		if candidate.Scope == types.SecretStoreScopePlatform {
			if platformAllowed {
				page.Stores = append(page.Stores, candidate)
			}
			continue
		}
		if allowedOwned[ownedPosition[i]] {
			page.Stores = append(page.Stores, candidate)
		}
	}
	return page, nil
}
