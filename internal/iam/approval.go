package iam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/types"
)

const (
	// ProjectionApprovalPending means desired state is parked before any IAM
	// document or projection write, awaiting an independent decision.
	ProjectionApprovalPending ProjectionState = "pending_approval"
)

var (
	ErrApprovalExpired = errors.New("iam: approval has expired")
	ErrApprovalClosed  = errors.New("iam: approval is no longer pending")
	ErrApprovalRevoked = errors.New("iam: approval eligibility has been revoked")
)

// ApplyApprovalInput binds one reviewed plan and idempotency key to its
// authenticated requester. The approval request stores this exact envelope.
type ApplyApprovalInput struct {
	OrgID          string
	Actor          Actor
	Plan           Plan
	IdempotencyKey string
}

// ApplyApprovalResult describes whether apply may write desired state now.
type ApplyApprovalResult struct {
	Approved   bool
	ApprovalID string
	State      ProjectionState
}

// ApplyApprovalGate is implemented by the existing approvals service. The
// querier is the IAM apply transaction, so parking is atomic with plan checks.
type ApplyApprovalGate interface {
	GateIAMApply(ctx context.Context, q db.Querier, input ApplyApprovalInput) (ApplyApprovalResult, error)
}

// IAMApplyApprovalSpec is the immutable approval-request payload used for
// idempotent retries and outbox resume. It contains no OpenFGA client objects.
type IAMApplyApprovalSpec struct {
	Plan           Plan   `json:"plan"`
	IdempotencyKey string `json:"idempotencyKey"`
	Actor          Actor  `json:"actor"`
}

// ApprovalLoader reads one decided request without exposing it across orgs.
type ApprovalLoader interface {
	Get(ctx context.Context, orgID, approvalID string) (*types.ApprovalRequest, error)
}

// ApprovalResumeHandler releases approved IAM plans through the normal Apply
// path, which revalidates the plan, requester, approver, and expiry before any
// desired-state or projection write.
type ApprovalResumeHandler struct {
	service   *Service
	approvals ApprovalLoader
}

func NewApprovalResumeHandler(service *Service, approvals ApprovalLoader) *ApprovalResumeHandler {
	return &ApprovalResumeHandler{service: service, approvals: approvals}
}

func (h *ApprovalResumeHandler) EventTypes() []string { return []string{types.EventApprovalDecided} }

func (h *ApprovalResumeHandler) Handle(ctx context.Context, event *types.OutboxEvent) error {
	var payload types.ApprovalPayload
	if err := json.Unmarshal(event.Payload, &payload); err != nil {
		return err
	}
	if payload.State != types.ApprovalStateApproved {
		return nil
	}
	req, err := h.approvals.Get(ctx, payload.OrgID, payload.ApprovalID)
	if err != nil {
		return err
	}
	if req.Action != types.ApprovalActionIAMApply {
		return nil
	}
	var spec IAMApplyApprovalSpec
	if err := json.Unmarshal(req.Spec, &spec); err != nil {
		return audit.Permanent(err)
	}
	if req.OrgID != spec.Plan.OrgID || req.Requester != spec.Actor.UserID || spec.IdempotencyKey == "" {
		return audit.Permanent(fmt.Errorf("iam: approval request payload does not match its organization or requester"))
	}
	outcome, err := h.service.Apply(ctx, spec.Actor, spec.Plan, spec.IdempotencyKey)
	if err != nil {
		var validation *ValidationError
		switch {
		case errors.Is(err, ErrStalePlan), errors.Is(err, ErrSourceGenerationChanged), errors.Is(err, ErrResourceSelectionChanged),
			errors.Is(err, ErrPublicationChanged), errors.Is(err, ErrLastEffectiveAdmin), errors.Is(err, ErrPermissionDenied),
			errors.Is(err, ErrApprovalExpired), errors.Is(err, ErrApprovalClosed), errors.Is(err, ErrApprovalRevoked),
			errors.Is(err, ErrPlanHash), errors.Is(err, ErrIdempotencyConflict):
			return audit.Permanent(err)
		case errors.As(err, &validation):
			return audit.Permanent(err)
		default:
			return fmt.Errorf("iam: resume approval %s: %w", req.ID, err)
		}
	}
	if outcome.ProjectionState == ProjectionApprovalPending {
		return audit.Permanent(fmt.Errorf("iam: approved request %s remained pending", req.ID))
	}
	return nil
}
