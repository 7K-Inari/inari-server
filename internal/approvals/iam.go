package approvals

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/planlimits"
	"github.com/7K-Inari/inari-server/internal/types"
)

// findIAMApply returns the newest request for one actor/idempotency key.
func (s *Store) findIAMApply(ctx context.Context, q db.Querier, orgID, actor, key string) (*types.ApprovalRequest, bool, error) {
	const query = `SELECT ` + approvalCols + ` FROM approval_requests
		WHERE org_id=$1 AND action=$2 AND requester=$3 AND spec->>'idempotencyKey'=$4
		ORDER BY created_at DESC LIMIT 1`
	req, err := scanApproval(q.QueryRow(ctx, query, orgID, types.ApprovalActionIAMApply, actor, key))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return req, true, nil
}

func iamApprovalExpired(req *types.ApprovalRequest, now time.Time) bool {
	return req.ExpiresAt != nil && !now.Before(*req.ExpiresAt)
}

// GateIAMApply parks a high-risk reviewed plan before any desired-state write.
// Retries reuse the exact request; only an unexpired independent approval may
// release it. Disabled four-eyes affects new requests only and never bypasses
// an existing approval's audit trail.
func (s *Service) GateIAMApply(ctx context.Context, q db.Querier, input iam.ApplyApprovalInput) (iam.ApplyApprovalResult, error) {
	if input.OrgID == "" || input.Plan.OrgID != input.OrgID || input.Actor.UserID == "" || input.IdempotencyKey == "" {
		return iam.ApplyApprovalResult{}, fmt.Errorf("approvals: invalid IAM apply gate input")
	}
	existing, found, err := s.store.findIAMApply(ctx, q, input.OrgID, input.Actor.UserID, input.IdempotencyKey)
	if err != nil {
		return iam.ApplyApprovalResult{}, err
	}
	if found {
		var spec iam.IAMApplyApprovalSpec
		if err := json.Unmarshal(existing.Spec, &spec); err != nil {
			return iam.ApplyApprovalResult{}, err
		}
		if spec.Plan.PlanHash != input.Plan.PlanHash {
			return iam.ApplyApprovalResult{}, iam.ErrIdempotencyConflict
		}
		return s.releaseIAMApply(ctx, existing)
	}
	if !input.Plan.ApprovalRequired {
		return iam.ApplyApprovalResult{Approved: true}, nil
	}

	rec, stored, err := s.store.getConfig(ctx, q, input.OrgID)
	if err != nil {
		return iam.ApplyApprovalResult{}, err
	}
	config := DefaultConfig()
	if stored {
		config = rec.Config
	}
	if !config.IAMFourEyes {
		return iam.ApplyApprovalResult{Approved: true}, nil
	}
	evaluation, err := s.evaluateLimits(ctx, input.OrgID)
	if err != nil {
		return iam.ApplyApprovalResult{}, err
	}
	if err := evaluation.CheckFeature(planlimits.GateApprovals); err != nil {
		return iam.ApplyApprovalResult{}, err
	}
	ttl, err := config.TTLDuration()
	if err != nil || ttl <= 0 {
		return iam.ApplyApprovalResult{}, fmt.Errorf("approvals: invalid IAM approval TTL")
	}
	expires := s.now().Add(ttl)
	spec, err := json.Marshal(iam.IAMApplyApprovalSpec{Plan: input.Plan, IdempotencyKey: input.IdempotencyKey, Actor: input.Actor})
	if err != nil {
		return iam.ApplyApprovalResult{}, err
	}
	req := &types.ApprovalRequest{
		OrgID: input.OrgID, Name: "Apply high-risk IAM plan " + input.Plan.PlanHash,
		Spec: spec, Requester: input.Actor.UserID,
		Action: types.ApprovalActionIAMApply, ExpiresAt: &expires,
	}
	if err := s.store.createLifecycle(ctx, q, req); err != nil {
		return iam.ApplyApprovalResult{}, err
	}
	if err := s.audit.Record(ctx, q, &types.AuditEvent{
		OrgID: input.OrgID, Actor: input.Actor.UserID, Action: "approval.requested",
		ObjectType: "approval_request", ObjectID: req.ID,
		Payload: json.RawMessage(fmt.Sprintf(`{"planHash":%q}`, input.Plan.PlanHash)),
	}); err != nil {
		return iam.ApplyApprovalResult{}, err
	}
	if err := audit.AppendOutbox(ctx, q, input.OrgID, types.EventApprovalRequested, types.ApprovalPayload{
		OrgID: input.OrgID, ApprovalID: req.ID, State: types.ApprovalStatePending,
	}); err != nil {
		return iam.ApplyApprovalResult{}, err
	}
	return iam.ApplyApprovalResult{ApprovalID: req.ID, State: iam.ProjectionApprovalPending}, nil
}

func (s *Service) releaseIAMApply(ctx context.Context, req *types.ApprovalRequest) (iam.ApplyApprovalResult, error) {
	if iamApprovalExpired(req, s.now()) {
		return iam.ApplyApprovalResult{}, iam.ErrApprovalExpired
	}
	switch req.State {
	case types.ApprovalStatePending:
		return iam.ApplyApprovalResult{ApprovalID: req.ID, State: iam.ProjectionApprovalPending}, nil
	case types.ApprovalStateApproved:
		if req.Approver == "" || sameActor(req.Requester, req.Approver) || s.semanticAuthz == nil {
			return iam.ApplyApprovalResult{}, iam.ErrApprovalRevoked
		}
		if err := s.authorizeSemanticApprover(ctx, req, req.Approver); err != nil {
			return iam.ApplyApprovalResult{}, fmt.Errorf("%w: %v", iam.ErrApprovalRevoked, err)
		}
		return iam.ApplyApprovalResult{Approved: true, ApprovalID: req.ID}, nil
	default:
		return iam.ApplyApprovalResult{}, iam.ErrApprovalClosed
	}
}
