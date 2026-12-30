package fleetmanager

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/orgauth"
	"github.com/7K-Inari/inari-server/internal/types"
)

const (
	semanticFleetDefaultLimit = 50
	semanticFleetMaxLimit     = 100
)

// SemanticCatalog pins only after exact catalog identity/publication checks.
type SemanticCatalog interface {
	SetPin(ctx context.Context, subject authz.Subject, orgID, itemID, version string) error
}

// SemanticService applies typed checks to fleet resources and bulk targets.
type SemanticService struct {
	svc        *Service
	authorizer authz.SemanticAuthorizer
	catalog    SemanticCatalog
}

func NewSemanticService(svc *Service, authorizer authz.SemanticAuthorizer, catalog SemanticCatalog) (*SemanticService, error) {
	if svc == nil || svc.db == nil || svc.store == nil || authorizer == nil || catalog == nil {
		return nil, errors.New("fleetmanager: semantic service dependencies are required")
	}
	return &SemanticService{svc: svc, authorizer: authorizer, catalog: catalog}, nil
}

type SemanticListOptions struct {
	Kind      string
	ClusterID string
	Status    string
	RolloutID string
	Stage     int
	Limit     int
	Cursor    string
}

func (s *SemanticService) CheckSet(ctx context.Context, subject authz.Subject, orgID, setID string, action authz.Action) (*types.ClusterSet, error) {
	set, err := s.svc.GetClusterSet(ctx, orgID, setID)
	if err != nil {
		return nil, err
	}
	resource, err := iam.StructuralResourceRef(orgID, "cluster_set", set.ID)
	if err != nil {
		return nil, err
	}
	allowed, err := s.authorizer.Check(ctx, authz.CheckRequest{OrgID: authz.OrgID(orgID), Subject: subject, Action: action, Resource: resource})
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, ErrNotFound
	}
	return set, nil
}

func (s *SemanticService) CheckRollout(ctx context.Context, subject authz.Subject, orgID, rolloutID string, action authz.Action) (*types.Rollout, error) {
	rollout, err := s.svc.GetRollout(ctx, orgID, rolloutID)
	if err != nil {
		return nil, err
	}
	resource, err := iam.StructuralResourceRef(orgID, "rollout", rollout.ID)
	if err != nil {
		return nil, err
	}
	allowed, err := s.authorizer.Check(ctx, authz.CheckRequest{OrgID: authz.OrgID(orgID), Subject: subject, Action: action, Resource: resource})
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, ErrNotFound
	}
	return rollout, nil
}

func (s *SemanticService) CheckCluster(ctx context.Context, subject authz.Subject, orgID, clusterID string, action authz.Action) error {
	var owner string
	if err := s.svc.db.Pool.QueryRow(ctx, `SELECT org_id FROM clusters WHERE id=$1`, clusterID).Scan(&owner); err != nil || owner != orgID {
		return ErrNotFound
	}
	resource, err := iam.StructuralResourceRef(orgID, "cluster", clusterID)
	if err != nil {
		return err
	}
	allowed, err := s.authorizer.Check(ctx, authz.CheckRequest{OrgID: authz.OrgID(orgID), Subject: subject, Action: action, Resource: resource})
	if err != nil {
		return err
	}
	if !allowed {
		return ErrNotFound
	}
	return nil
}

func (s *SemanticService) CheckApproval(ctx context.Context, subject authz.Subject, orgID, approvalID string) error {
	var owner string
	if err := s.svc.db.Pool.QueryRow(ctx, `SELECT org_id FROM approval_requests WHERE id=$1`, approvalID).Scan(&owner); err != nil || owner != orgID {
		return ErrNotFound
	}
	resource, err := iam.StructuralResourceRef(orgID, "approval_request", approvalID)
	if err != nil {
		return err
	}
	allowed, err := s.authorizer.Check(ctx, authz.CheckRequest{OrgID: authz.OrgID(orgID), Subject: subject, Action: "approvals.requests.decide", Resource: resource})
	if err != nil {
		return err
	}
	if !allowed {
		return ErrNotFound
	}
	return nil
}

func (s *SemanticService) CheckPack(ctx context.Context, subject authz.Subject, orgID, packID string) error {
	if subject.OrgID != authz.OrgID(orgID) {
		return ErrNotFound
	}
	var owner *string
	if err := s.svc.db.Pool.QueryRow(ctx, `SELECT org_id FROM policy_packs WHERE id=$1`, packID).Scan(&owner); err != nil {
		return err
	}
	if owner == nil || *owner == "" {
		request, err := orgauth.OrganizationCheckRequest(orgID, subject.UserID, "policies.packs.manage")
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
	if *owner != orgID {
		return ErrNotFound
	}
	resource, err := iam.StructuralResourceRef(orgID, "policy_pack", packID)
	if err != nil {
		return err
	}
	allowed, err := s.authorizer.Check(ctx, authz.CheckRequest{OrgID: authz.OrgID(orgID), Subject: subject, Action: "policies.packs.manage", Resource: resource})
	if err != nil {
		return err
	}
	if !allowed {
		return ErrNotFound
	}
	return nil
}

func (s *SemanticService) filter(ctx context.Context, subject authz.Subject, orgID, kind string, action authz.Action, candidates []any) ([]any, error) {
	if len(candidates) == 0 {
		return []any{}, nil
	}
	refs := make([]authz.ResourceRef, len(candidates))
	for i, candidate := range candidates {
		var storedID string
		switch value := candidate.(type) {
		case types.ClusterSet:
			storedID = value.ID
		case types.Rollout:
			storedID = value.ID
		case types.DriftEvent:
			storedID = value.ID
		case types.AgentChannel:
			storedID = value.ClusterSetID
		case types.Cluster:
			storedID = value.ID
		default:
			return nil, errors.New("fleetmanager: unsupported semantic candidate")
		}
		refKind := kind
		if kind == "agent_channel" {
			refKind = "cluster_set"
		}
		ref, err := iam.StructuralResourceRef(orgID, refKind, storedID)
		if err != nil {
			return nil, err
		}
		refs[i] = ref
	}
	decisions, err := s.authorizer.BatchCheck(ctx, authz.BatchCheckRequest{
		OrgID: authz.OrgID(orgID), Subject: subject, Action: action, ResourceKind: refs[0].Kind, Candidates: refs,
	})
	if err != nil {
		return nil, err
	}
	if len(decisions) != len(candidates) {
		return nil, errors.New("fleetmanager: semantic BatchCheck returned an incomplete page")
	}
	out := []any{}
	for i, decision := range decisions {
		if decision.Resource != refs[i] {
			return nil, errors.New("fleetmanager: semantic BatchCheck changed candidate ordering")
		}
		if decision.Allowed {
			out = append(out, candidates[i])
		}
	}
	return out, nil
}

func (s *SemanticService) List(ctx context.Context, subject authz.Subject, orgID string, options SemanticListOptions) ([]any, string, error) {
	if subject.OrgID != authz.OrgID(orgID) {
		return nil, "", errors.New("fleetmanager: semantic subject organization mismatch")
	}
	if options.Limit == 0 {
		options.Limit = semanticFleetDefaultLimit
	}
	candidates, next, err := s.svc.store.listSemanticCandidates(ctx, s.svc.db.Pool, orgID, options)
	if err != nil {
		return nil, "", err
	}
	if options.Kind == "cluster" && len(candidates) > 0 {
		getter, ok := s.svc.clusters.(interface {
			GetCluster(ctx context.Context, id string) (*types.Cluster, error)
		})
		if !ok {
			return nil, "", errors.New("fleetmanager: semantic cluster getter is required")
		}
		for i, candidate := range candidates {
			cluster, err := getter.GetCluster(ctx, candidate.(types.Cluster).ID)
			if err != nil || cluster.OrgID != orgID {
				return nil, "", ErrNotFound
			}
			candidates[i] = *cluster
		}
	}
	action := map[string]authz.Action{
		"cluster_set": "fleet.cluster_sets.read", "rollout": "fleet.rollouts.read", "drift_event": "fleet.drift.read",
		"agent_channel": "fleet.cluster_sets.read", "cluster": "clusters.clusters.read", "rollout_target": "",
	}[options.Kind]
	if options.Kind == "rollout_target" {
		return candidates, next, nil
	}
	allowed, err := s.filter(ctx, subject, orgID, options.Kind, action, candidates)
	return allowed, next, err
}

func semanticBulkIDs(ids []string) ([]string, error) {
	if len(ids) == 0 || len(ids) > 100 {
		return nil, fmt.Errorf("%w: bulk IDs must contain 1..100 entries", ErrInvalidInput)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if id == "" || seen[id] {
			return nil, fmt.Errorf("%w: bulk IDs must be non-empty and unique", ErrInvalidInput)
		}
		seen[id] = true
		out = append(out, id)
	}
	return out, nil
}

func (s *SemanticService) BulkDecide(ctx context.Context, subject authz.Subject, orgID, approver string, ids []string, approve bool, reason string) ([]BulkItemResult, error) {
	ids, err := semanticBulkIDs(ids)
	if err != nil {
		return nil, err
	}
	if s.svc.decider == nil {
		return nil, errors.New("fleetmanager: approvals seam not wired")
	}
	results := []BulkItemResult{}
	for _, id := range ids {
		err := s.CheckApproval(ctx, subject, orgID, id)
		if err == nil {
			_, err = s.svc.decider.Decide(ctx, orgID, id, approver, approve, reason)
		}
		result := BulkItemResult{ID: id, OK: err == nil}
		if err != nil {
			result.Error = err.Error()
		}
		results = append(results, result)
	}
	return results, nil
}

func (s *SemanticService) BulkAssign(ctx context.Context, subject authz.Subject, orgID, actor, packID string, setIDs []string) ([]BulkItemResult, error) {
	setIDs, err := semanticBulkIDs(setIDs)
	if err != nil {
		return nil, err
	}
	if s.svc.assigner == nil {
		return nil, errors.New("fleetmanager: policy seam not wired")
	}
	if err := s.CheckPack(ctx, subject, orgID, packID); err != nil {
		return nil, err
	}
	results := []BulkItemResult{}
	for _, id := range setIDs {
		_, err := s.CheckSet(ctx, subject, orgID, id, "fleet.cluster_sets.manage")
		if err == nil {
			_, err = s.svc.assigner.Assign(ctx, actor, orgID, packID, types.PolicyTargetClusterSet, id)
		}
		result := BulkItemResult{ID: id, OK: err == nil}
		if err != nil {
			result.Error = err.Error()
		}
		results = append(results, result)
	}
	return results, nil
}

func (s *SemanticService) BulkPin(ctx context.Context, subject authz.Subject, orgID string, itemIDs []string, version string) ([]BulkItemResult, error) {
	itemIDs, err := semanticBulkIDs(itemIDs)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(version) == "" {
		return nil, fmt.Errorf("%w: version is required", ErrInvalidInput)
	}
	results := []BulkItemResult{}
	for _, id := range itemIDs {
		err := s.catalog.SetPin(ctx, subject, orgID, id, version)
		result := BulkItemResult{ID: id, OK: err == nil}
		if err != nil {
			result.Error = err.Error()
		}
		results = append(results, result)
	}
	return results, nil
}
