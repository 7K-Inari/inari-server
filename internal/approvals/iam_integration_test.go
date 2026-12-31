//go:build integration

package approvals

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
)

func newIAMApprovalService(t *testing.T, enabled bool) (*Service, *semanticApprovalAuthorizer) {
	t.Helper()
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES('org:acme','acme','Acme','kc-acme')`); err != nil {
		t.Fatal(err)
	}
	authorizer := &semanticApprovalAuthorizer{allowed: true}
	svc, err := NewSemanticService(NewService(database, NewStore(database), audit.NewStore(), nil, semanticApprovalItems{}), authorizer)
	if err != nil {
		t.Fatal(err)
	}
	if enabled {
		config := DefaultConfig()
		config.IAMFourEyes = true
		if _, err := svc.UpdateConfig(ctx, "admin", "org:acme", config); err != nil {
			t.Fatal(err)
		}
	}
	return svc, authorizer
}

func iamApplyGateInput() iam.ApplyApprovalInput {
	return iam.ApplyApprovalInput{
		OrgID:          "org:acme",
		Actor:          iam.Actor{UserID: "user-a", Source: "integration"},
		Plan:           iam.Plan{OrgID: "org:acme", PlanHash: "sha256:plan", ApprovalRequired: true},
		IdempotencyKey: "change-1",
	}
}

func TestIAMApplyGateDisabledDoesNotCreateRequest(t *testing.T) {
	svc, _ := newIAMApprovalService(t, false)
	result, err := svc.GateIAMApply(context.Background(), svc.db.Pool, iamApplyGateInput())
	if err != nil || !result.Approved || result.ApprovalID != "" {
		t.Fatalf("disabled GateIAMApply = %+v, %v", result, err)
	}
	var requests int
	if err := svc.db.Pool.QueryRow(context.Background(), `SELECT count(*) FROM approval_requests`).Scan(&requests); err != nil {
		t.Fatal(err)
	}
	if requests != 0 {
		t.Fatalf("disabled four-eyes created %d approval requests", requests)
	}
}

func TestIAMApplyGateSkipsLowRiskPlanWhenEnabled(t *testing.T) {
	svc, _ := newIAMApprovalService(t, true)
	input := iamApplyGateInput()
	input.Plan.ApprovalRequired = false
	result, err := svc.GateIAMApply(context.Background(), svc.db.Pool, input)
	if err != nil || !result.Approved || result.ApprovalID != "" {
		t.Fatalf("low-risk GateIAMApply = %+v, %v", result, err)
	}
	var requests int
	if err := svc.db.Pool.QueryRow(context.Background(), `SELECT count(*) FROM approval_requests`).Scan(&requests); err != nil {
		t.Fatal(err)
	}
	if requests != 0 {
		t.Fatalf("low-risk plan created %d approval requests", requests)
	}
}

func TestIAMApplyGateLifecycleAndIndependentApproval(t *testing.T) {
	svc, authorizer := newIAMApprovalService(t, true)
	ctx := context.Background()
	input := iamApplyGateInput()
	first, err := svc.GateIAMApply(ctx, svc.db.Pool, input)
	if err != nil || first.Approved || first.State != iam.ProjectionApprovalPending || first.ApprovalID == "" {
		t.Fatalf("initial GateIAMApply = %+v, %v", first, err)
	}
	retry, err := svc.GateIAMApply(ctx, svc.db.Pool, input)
	if err != nil || retry.ApprovalID != first.ApprovalID || retry.State != iam.ProjectionApprovalPending {
		t.Fatalf("idempotent GateIAMApply = %+v, %v", retry, err)
	}
	if _, err := svc.Decide(ctx, "org:acme", first.ApprovalID, "user-a", true, "self"); !errors.Is(err, ErrSelfApproval) {
		t.Fatalf("self approval error = %v, want ErrSelfApproval", err)
	}
	if _, err := svc.Decide(ctx, "org:acme", first.ApprovalID, "user-b", true, "independent"); err != nil {
		t.Fatalf("independent approval: %v", err)
	}
	var decideChecks, applyChecks int
	for _, check := range authorizer.checks {
		switch check.Action {
		case "approvals.requests.decide":
			decideChecks++
		case "iam.apply":
			applyChecks++
		}
	}
	if decideChecks != 1 || applyChecks != 1 {
		t.Fatalf("fresh approver checks = %+v", authorizer.checks)
	}
	approved, err := svc.GateIAMApply(ctx, svc.db.Pool, input)
	if err != nil || !approved.Approved || approved.ApprovalID != first.ApprovalID {
		t.Fatalf("approved GateIAMApply = %+v, %v", approved, err)
	}
	authorizer.allowed = false
	if _, err := svc.GateIAMApply(ctx, svc.db.Pool, input); !errors.Is(err, iam.ErrApprovalRevoked) {
		t.Fatalf("revoked approver GateIAMApply error = %v, want ErrApprovalRevoked", err)
	}
}

func TestIAMApplyGateRejectsExpiredApproval(t *testing.T) {
	svc, _ := newIAMApprovalService(t, true)
	ctx := context.Background()
	input := iamApplyGateInput()
	pending, err := svc.GateIAMApply(ctx, svc.db.Pool, input)
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	if _, err := svc.db.Pool.Exec(ctx, `UPDATE approval_requests SET expires_at=$2 WHERE id=$1`, pending.ApprovalID, past); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Decide(ctx, "org:acme", pending.ApprovalID, "user-b", true, "late"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.GateIAMApply(ctx, svc.db.Pool, input); !errors.Is(err, iam.ErrApprovalExpired) {
		t.Fatalf("expired GateIAMApply error = %v, want ErrApprovalExpired", err)
	}
}
