package cloudaccounts

import (
	"context"
	"errors"
	"fmt"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/types"
)

const (
	semanticAccountDefaultLimit = 50
	semanticAccountMaxLimit     = 100
)

// SemanticService applies typed authorization to current cloud-account rows.
type SemanticService struct {
	svc        *Service
	authorizer authz.SemanticAuthorizer
}

func NewSemanticService(svc *Service, authorizer authz.SemanticAuthorizer) (*SemanticService, error) {
	if svc == nil || svc.db == nil || svc.store == nil || authorizer == nil {
		return nil, errors.New("cloudaccounts: semantic service dependencies are required")
	}
	return &SemanticService{svc: svc, authorizer: authorizer}, nil
}

type SemanticListOptions struct {
	Limit  int
	Cursor string
}

type SemanticListPage struct {
	Accounts   []types.CloudAccount
	NextCursor string
}

func (s *SemanticService) CheckAccount(ctx context.Context, subject authz.Subject, orgID, accountID string, action authz.Action) (*types.CloudAccount, error) {
	if subject.OrgID != authz.OrgID(orgID) {
		return nil, ErrNotFound
	}
	account, err := s.svc.Get(ctx, orgID, accountID)
	if err != nil {
		return nil, err
	}
	resource, err := iam.StructuralResourceRef(orgID, "cloud_account", account.ID)
	if err != nil {
		return nil, err
	}
	allowed, err := s.authorizer.Check(ctx, authz.CheckRequest{OrgID: authz.OrgID(orgID), Subject: subject, Action: action, Resource: resource})
	if err != nil {
		return nil, fmt.Errorf("cloudaccounts: semantic account check: %w", err)
	}
	if !allowed {
		return nil, ErrNotFound
	}
	return account, nil
}

func (s *SemanticService) List(ctx context.Context, subject authz.Subject, orgID string, options SemanticListOptions) (*SemanticListPage, error) {
	if subject.OrgID != authz.OrgID(orgID) {
		return nil, errors.New("cloudaccounts: semantic subject organization mismatch")
	}
	if options.Limit == 0 {
		options.Limit = semanticAccountDefaultLimit
	}
	candidates, next, err := s.svc.store.ListSemanticCandidates(ctx, s.svc.db.Pool, orgID, options.Limit, options.Cursor)
	if err != nil {
		return nil, err
	}
	page := &SemanticListPage{Accounts: []types.CloudAccount{}, NextCursor: next}
	if len(candidates) == 0 {
		return page, nil
	}
	refs := make([]authz.ResourceRef, len(candidates))
	for i := range candidates {
		if candidates[i].OrgID != orgID {
			return nil, errors.New("cloudaccounts: candidate organization mismatch")
		}
		refs[i], err = iam.StructuralResourceRef(orgID, "cloud_account", candidates[i].ID)
		if err != nil {
			return nil, err
		}
	}
	decisions, err := s.authorizer.BatchCheck(ctx, authz.BatchCheckRequest{
		OrgID: authz.OrgID(orgID), Subject: subject, Action: "cloud_accounts.read", ResourceKind: "cloud_account", Candidates: refs,
	})
	if err != nil {
		return nil, fmt.Errorf("cloudaccounts: semantic candidate BatchCheck: %w", err)
	}
	if len(decisions) != len(candidates) {
		return nil, errors.New("cloudaccounts: semantic BatchCheck returned an incomplete page")
	}
	for i, decision := range decisions {
		if decision.Resource != refs[i] {
			return nil, errors.New("cloudaccounts: semantic BatchCheck changed candidate ordering")
		}
		if decision.Allowed {
			page.Accounts = append(page.Accounts, candidates[i])
		}
	}
	return page, nil
}

func (s *SemanticService) CheckCluster(ctx context.Context, subject authz.Subject, orgID, clusterID string) error {
	if subject.OrgID != authz.OrgID(orgID) {
		return ErrNotFound
	}
	var owner string
	if err := s.svc.db.Pool.QueryRow(ctx, `SELECT org_id FROM clusters WHERE id=$1`, clusterID).Scan(&owner); err != nil || owner != orgID {
		return ErrNotFound
	}
	resource, err := iam.StructuralResourceRef(orgID, "cluster", clusterID)
	if err != nil {
		return err
	}
	allowed, err := s.authorizer.Check(ctx, authz.CheckRequest{OrgID: authz.OrgID(orgID), Subject: subject, Action: "clusters.clusters.read", Resource: resource})
	if err != nil {
		return fmt.Errorf("cloudaccounts: semantic cluster check: %w", err)
	}
	if !allowed {
		return ErrNotFound
	}
	return nil
}
