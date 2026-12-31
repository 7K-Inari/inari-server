package approvals

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/types"
)

const (
	semanticApprovalDefaultLimit = 50
	semanticApprovalMaxLimit     = 100
)

// NewSemanticService clones the approval service with typed tenant authorization.
func NewSemanticService(svc *Service, authorizer authz.SemanticAuthorizer) (*Service, error) {
	if svc == nil || authorizer == nil {
		return nil, errors.New("approvals: semantic service dependencies are required")
	}
	clone := *svc
	clone.semanticAuthz = authorizer
	return &clone, nil
}

func (s *Service) checkSemanticOrganization(ctx context.Context, orgID, subject string, action authz.Action) error {
	request, err := organizationApprovalCheck(orgID, subject, action)
	if err != nil {
		return err
	}
	allowed, err := s.semanticAuthz.Check(ctx, request)
	if err != nil {
		return err
	}
	if !allowed {
		return ErrApproverRole
	}
	return nil
}

func organizationApprovalCheck(orgID, subject string, action authz.Action) (authz.CheckRequest, error) {
	resource := authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: "organization", ID: strings.TrimPrefix(orgID, "org:")}
	if _, err := resource.OpenFGAObject(); err != nil {
		return authz.CheckRequest{}, err
	}
	request := authz.CheckRequest{
		OrgID: authz.OrgID(orgID), Subject: authz.Subject{OrgID: authz.OrgID(orgID), UserID: strings.TrimPrefix(subject, "user:")}, Action: action, Resource: resource,
	}
	if _, err := request.Subject.OpenFGAUser(); err != nil {
		return authz.CheckRequest{}, err
	}
	if _, err := authz.CanonicalActionRegistry().IdentityRelation(string(action), resource.Kind); err != nil {
		return authz.CheckRequest{}, err
	}
	return request, nil
}

func (s *Service) checkSemanticApproval(ctx context.Context, orgID, approvalID, subject string, action authz.Action) error {
	request, err := s.Get(ctx, orgID, approvalID)
	if err != nil {
		return err
	}
	resource, err := iam.StructuralResourceRef(orgID, "approval_request", request.ID)
	if err != nil {
		return err
	}
	allowed, err := s.semanticAuthz.Check(ctx, authz.CheckRequest{
		OrgID: authz.OrgID(orgID), Subject: authz.Subject{OrgID: authz.OrgID(orgID), UserID: strings.TrimPrefix(subject, "user:")}, Action: action, Resource: resource,
	})
	if err != nil {
		return fmt.Errorf("approvals: semantic request check: %w", err)
	}
	if !allowed {
		if action == "approvals.requests.read" {
			return ErrNotFound
		}
		return ErrApproverRole
	}
	return nil
}

func (s *Service) platformAllows(ctx context.Context, approver string) (bool, error) {
	if s.platform == nil {
		return false, nil
	}
	return s.platform.Check(ctx, authz.UserObject(strings.TrimPrefix(approver, "user:")), authz.RelationOrgCreator, authz.ObjectPlatform)
}

func (s *Service) authorizeSemanticApprover(ctx context.Context, request *types.ApprovalRequest, approver string) error {
	if request.Action == types.ApprovalActionIAMApply {
		if sameActor(request.Requester, approver) {
			return ErrSelfApproval
		}
		if err := s.checkSemanticApproval(ctx, request.OrgID, request.ID, approver, "approvals.requests.decide"); err != nil {
			return err
		}
		return s.checkSemanticOrganization(ctx, request.OrgID, approver, "iam.apply")
	}
	if request.Action != "" {
		if sameActor(request.Requester, approver) {
			return ErrSelfApproval
		}
		platform, err := s.platformAllows(ctx, approver)
		if err != nil {
			return err
		}
		if platform {
			return nil
		}
		if err := s.checkSemanticApproval(ctx, request.OrgID, request.ID, approver, "approvals.requests.decide"); err != nil {
			return err
		}
		if err := s.checkSemanticOrganization(ctx, request.OrgID, approver, "clusters.register"); err != nil {
			return err
		}
		return nil
	}
	if err := s.checkSemanticApproval(ctx, request.OrgID, request.ID, approver, "approvals.requests.decide"); err != nil {
		return err
	}
	item, err := s.items.GetItemByID(ctx, request.ItemID)
	if err != nil {
		return err
	}
	platformOps := false
	if policyFor(item) == types.ApprovalPolicyPlatformAdmin {
		if err := s.checkSemanticOrganization(ctx, request.OrgID, approver, "clusters.register"); err != nil {
			return err
		}
		platformOps = true
	}
	return checkApprover(item, request, approver, platformOps)
}

type SemanticListOptions struct {
	State     string
	Requester string
	Limit     int
	Cursor    string
}

type SemanticListPage struct {
	Approvals  []types.ApprovalRequest
	NextCursor string
}

func (s *Service) ListSemantic(ctx context.Context, subject authz.Subject, orgID string, options SemanticListOptions) (*SemanticListPage, error) {
	if subject.OrgID != authz.OrgID(orgID) {
		return nil, errors.New("approvals: semantic subject organization mismatch")
	}
	if options.Limit == 0 {
		options.Limit = semanticApprovalDefaultLimit
	}
	candidates, next, err := s.store.listSemanticCandidates(ctx, s.db.Pool, orgID, options.State, options.Requester, options.Limit, options.Cursor)
	if err != nil {
		return nil, err
	}
	page := &SemanticListPage{Approvals: []types.ApprovalRequest{}, NextCursor: next}
	if len(candidates) == 0 {
		return page, nil
	}
	refs := make([]authz.ResourceRef, len(candidates))
	for i := range candidates {
		if candidates[i].OrgID != orgID {
			return nil, errors.New("approvals: candidate organization mismatch")
		}
		refs[i], err = iam.StructuralResourceRef(orgID, "approval_request", candidates[i].ID)
		if err != nil {
			return nil, err
		}
	}
	decisions, err := s.semanticAuthz.BatchCheck(ctx, authz.BatchCheckRequest{
		OrgID: authz.OrgID(orgID), Subject: subject, Action: "approvals.requests.read", ResourceKind: "approval_request", Candidates: refs,
	})
	if err != nil {
		return nil, err
	}
	if len(decisions) != len(candidates) {
		return nil, errors.New("approvals: semantic BatchCheck returned an incomplete page")
	}
	for i, decision := range decisions {
		if decision.Resource != refs[i] {
			return nil, errors.New("approvals: semantic BatchCheck changed candidate ordering")
		}
		if decision.Allowed {
			page.Approvals = append(page.Approvals, candidates[i])
		}
	}
	return page, nil
}
