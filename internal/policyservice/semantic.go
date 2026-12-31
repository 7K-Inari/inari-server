package policyservice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/orgauth"
	"github.com/7K-Inari/inari-server/internal/resourcetargets"
	"github.com/7K-Inari/inari-server/internal/types"
)

// SemanticTargets resolves exact deployment targets for policy evaluation.
type SemanticTargets interface {
	ResolveResource(ctx context.Context, orgID, subject, capability string, action resourcetargets.Action, ref resourcetargets.TargetResourceRef, selection json.RawMessage) (*resourcetargets.ResolvedTarget, error)
}

// SemanticService applies exact pack and organization collection checks.
type SemanticService struct {
	svc        *Service
	authorizer authz.SemanticAuthorizer
	targets    SemanticTargets
}

func NewSemanticService(svc *Service, authorizer authz.SemanticAuthorizer, targets SemanticTargets) (*SemanticService, error) {
	if svc == nil || svc.db == nil || svc.store == nil || authorizer == nil || targets == nil {
		return nil, errors.New("policyservice: semantic service dependencies are required")
	}
	return &SemanticService{svc: svc, authorizer: authorizer, targets: targets}, nil
}

func (s *SemanticService) CheckOrganization(ctx context.Context, subject authz.Subject, orgID string, action authz.Action) error {
	if subject.OrgID != authz.OrgID(orgID) {
		return ErrPackNotFound
	}
	request, err := orgauth.OrganizationCheckRequest(orgID, subject.UserID, action)
	if err != nil {
		return err
	}
	allowed, err := s.authorizer.Check(ctx, request)
	if err != nil {
		return err
	}
	if !allowed {
		return ErrPackNotFound
	}
	return nil
}

func (s *SemanticService) CheckPack(ctx context.Context, subject authz.Subject, orgID, packID string, action authz.Action) (*types.PolicyPack, error) {
	if subject.OrgID != authz.OrgID(orgID) {
		return nil, ErrPackNotFound
	}
	pack, err := s.svc.GetPolicyPack(ctx, orgID, packID)
	if err != nil {
		return nil, err
	}
	if pack.OrgID == "" {
		if err := s.CheckOrganization(ctx, subject, orgID, action); err != nil {
			return nil, err
		}
		return pack, nil
	}
	resource, err := iam.StructuralResourceRef(orgID, "policy_pack", pack.ID)
	if err != nil {
		return nil, err
	}
	allowed, err := s.authorizer.Check(ctx, authz.CheckRequest{OrgID: authz.OrgID(orgID), Subject: subject, Action: action, Resource: resource})
	if err != nil {
		return nil, fmt.Errorf("policyservice: semantic pack check: %w", err)
	}
	if !allowed {
		return nil, ErrPackNotFound
	}
	return pack, nil
}

func (s *SemanticService) ResolveEvaluationCluster(ctx context.Context, subject authz.Subject, orgID, clusterID string) (*types.Cluster, error) {
	resolved, err := s.targets.ResolveResource(ctx, orgID, "user:"+subject.UserID, resourcetargets.CapabilityDeploymentCluster,
		resourcetargets.ActionProvision, resourcetargets.TargetResourceRef{Kind: resourcetargets.ResourceKindCluster, ID: clusterID}, nil)
	if err != nil {
		return nil, err
	}
	if resolved == nil || resolved.Cluster == nil || resolved.Cluster.OrgID != orgID {
		return nil, resourcetargets.ErrTargetNotFound
	}
	return resolved.Cluster, nil
}

func (s *SemanticService) ListPacks(ctx context.Context, subject authz.Subject, orgID string, limit int, cursor string) ([]types.PolicyPack, string, error) {
	if subject.OrgID != authz.OrgID(orgID) {
		return nil, "", ErrPackNotFound
	}
	candidates, next, err := s.svc.store.listSemanticCandidates(ctx, s.svc.db.Pool, "policy_packs", orgID, "", limit, cursor)
	if err != nil {
		return nil, "", err
	}
	packs := make([]types.PolicyPack, len(candidates))
	owned := []int{}
	refs := []authz.ResourceRef{}
	for i, candidate := range candidates {
		pack := candidate.(types.PolicyPack)
		packs[i] = pack
		if pack.OrgID == "" {
			continue
		}
		ref, err := iam.StructuralResourceRef(orgID, "policy_pack", pack.ID)
		if err != nil {
			return nil, "", err
		}
		owned = append(owned, i)
		refs = append(refs, ref)
	}
	allowed := map[int]bool{}
	if len(owned) < len(packs) {
		if err := s.CheckOrganization(ctx, subject, orgID, "policies.packs.read"); err == nil {
			for i, pack := range packs {
				if pack.OrgID == "" {
					allowed[i] = true
				}
			}
		} else if !errors.Is(err, ErrPackNotFound) {
			return nil, "", err
		}
	}
	if len(refs) > 0 {
		decisions, err := s.authorizer.BatchCheck(ctx, authz.BatchCheckRequest{
			OrgID: authz.OrgID(orgID), Subject: subject, Action: "policies.packs.read", ResourceKind: "policy_pack", Candidates: refs,
		})
		if err != nil {
			return nil, "", err
		}
		if len(decisions) != len(refs) {
			return nil, "", errors.New("policyservice: semantic BatchCheck returned an incomplete page")
		}
		for i, decision := range decisions {
			if decision.Resource != refs[i] {
				return nil, "", errors.New("policyservice: semantic BatchCheck changed candidate ordering")
			}
			allowed[owned[i]] = decision.Allowed
		}
	}
	out := []types.PolicyPack{}
	for i, pack := range packs {
		if allowed[i] {
			out = append(out, pack)
		}
	}
	return out, next, nil
}
