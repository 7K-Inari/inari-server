//go:build integration

package iam_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/7K-Inari/inari-server/internal/approvals"
	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/7K-Inari/inari-server/internal/types"
)

type fourEyesAuthorizer struct {
	allowed map[string]map[authz.Action]bool
}

func (a *fourEyesAuthorizer) Check(_ context.Context, request authz.CheckRequest) (bool, error) {
	if request.Subject.UserID == "user-a" {
		return true, nil
	}
	return a.allowed[request.Subject.UserID][request.Action], nil
}

func (a *fourEyesAuthorizer) BatchCheck(_ context.Context, request authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
	decisions := make([]authz.BatchCheckDecision, 0, len(request.Candidates))
	for _, candidate := range request.Candidates {
		allowed := request.Subject.UserID == "user-a" || a.allowed[request.Subject.UserID][request.Action]
		decisions = append(decisions, authz.BatchCheckDecision{Resource: candidate, Allowed: allowed})
	}
	return decisions, nil
}

type fourEyesFixture struct {
	database  *db.DB
	service   *iam.Service
	approvals *approvals.Service
	orgID     string
	revision  int64
	plan      iam.Plan
	actor     iam.Actor
}

func newFourEyesFixture(t *testing.T, enabled bool) *fourEyesFixture {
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
	const orgID = "org:org-a"
	if _, err := database.Pool.Exec(ctx, `INSERT INTO users(id) VALUES('user-a'),('user-b')`); err != nil {
		t.Fatal(err)
	}
	statements := []string{
		`INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES($1,'org-a','Org A','kc-org-a')`,
		`INSERT INTO organization_members(org_id,user_id) VALUES($1,'user-a'),($1,'user-b')`,
		`INSERT INTO clusters(id,org_id,name) VALUES('cluster-a',$1,'cluster-a')`,
		`INSERT INTO roles(org_id,name,display_name) VALUES($1,'legacy','Legacy')`,
		`INSERT INTO teams(org_id,name,role_id,keycloak_group_path)
		 SELECT $1,v.name,r.id,'/org-a/'||v.name FROM (VALUES('org-admins'),('platform-team'),('developers'),('viewers')) AS v(name), roles r WHERE r.org_id=$1 AND r.name='legacy'`,
		`INSERT INTO team_memberships(org_id,team_id,user_id) SELECT $1,id,'user-a' FROM teams WHERE org_id=$1 AND name='org-admins'`,
	}
	for _, statement := range statements {
		if _, err := database.Pool.Exec(ctx, statement, orgID); err != nil {
			t.Fatal(err)
		}
	}
	if err := iam.NewStore(database).EnsureOrganization(ctx, database.Pool, orgID); err != nil {
		t.Fatal(err)
	}
	resolver, err := iam.NewSQLResourceResolver(database.Pool, iam.DefaultResolverLimits())
	if err != nil {
		t.Fatal(err)
	}
	seeded, err := iam.NewStore(database).SeedDefaultsAtomic(ctx, orgID, resolver)
	if err != nil {
		t.Fatal(err)
	}
	authorizer := &fourEyesAuthorizer{allowed: map[string]map[authz.Action]bool{
		"user-a": {"iam.apply": true, "catalog.resource_policies.apply": true, "templates.resource_policies.apply": true},
		"user-b": {"iam.apply": true, "approvals.requests.decide": true},
	}}
	service, err := iam.NewService(database, authorizer, iam.PlatformCuratorFunc(func(context.Context, string) (bool, error) { return false, nil }))
	if err != nil {
		t.Fatal(err)
	}
	approvalSvc, err := approvals.NewSemanticService(approvals.NewService(database, approvals.NewStore(database), audit.NewStore(), nil, nil), authorizer)
	if err != nil {
		t.Fatal(err)
	}
	service.WithApplyApprovalGate(approvalSvc)
	if enabled {
		config := approvals.DefaultConfig()
		config.IAMFourEyes = true
		if _, err := approvalSvc.UpdateConfig(ctx, "user-a", orgID, config); err != nil {
			t.Fatal(err)
		}
	}
	actor := iam.Actor{UserID: "user-a", Source: "integration"}
	plan, err := service.Plan(ctx, actor, iam.PlanRequest{OrgID: orgID, ExpectedRevision: &seeded.Revision, Bundle: iam.Bundle{Policies: []iam.Policy{{
		DocumentMeta: iam.DocumentMeta{OrgID: orgID, Name: "wildcard-reader"},
		Statements:   []iam.Statement{{Sid: "Wildcard", Effect: iam.EffectAllow, Actions: []string{"catalog.items.read"}, Resources: []string{iam.NewWholeTypeIRN(orgID, "catalog_item")}}},
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	if !plan.ApprovalRequired {
		t.Fatal("whole-type policy was not classified as high-risk")
	}
	return &fourEyesFixture{database: database, service: service, approvals: approvalSvc, orgID: orgID, revision: seeded.Revision, plan: plan, actor: actor}
}

func TestServiceHighRiskApplyProceedsWhenFourEyesDisabled(t *testing.T) {
	fixture := newFourEyesFixture(t, false)
	outcome, err := fixture.service.Apply(context.Background(), fixture.actor, fixture.plan, "disabled-high-risk")
	if err != nil || outcome.ProjectionState != iam.ProjectionPending || outcome.Revision != fixture.revision+1 {
		t.Fatalf("disabled high-risk Apply = %+v, %v", outcome, err)
	}
	var requests int
	if err := fixture.database.Pool.QueryRow(context.Background(), `SELECT count(*) FROM approval_requests`).Scan(&requests); err != nil {
		t.Fatal(err)
	}
	if requests != 0 {
		t.Fatalf("disabled four-eyes created %d approval requests", requests)
	}
}

func TestServiceFourEyesParksAndResumesWithIndependentApproval(t *testing.T) {
	fixture := newFourEyesFixture(t, true)
	ctx := context.Background()
	outcome, err := fixture.service.Apply(ctx, fixture.actor, fixture.plan, "enabled-high-risk")
	if err != nil || outcome.ProjectionState != iam.ProjectionApprovalPending || outcome.ApprovalID == "" || outcome.Revision != fixture.revision {
		t.Fatalf("pending high-risk Apply = %+v, %v", outcome, err)
	}
	retry, err := fixture.service.Apply(ctx, fixture.actor, fixture.plan, "enabled-high-risk")
	if err != nil || retry.ApprovalID != outcome.ApprovalID {
		t.Fatalf("idempotent pending Apply = %+v, %v", retry, err)
	}
	var pendingRequests int
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT count(*) FROM approval_requests`).Scan(&pendingRequests); err != nil {
		t.Fatal(err)
	}
	if pendingRequests != 1 {
		t.Fatalf("pending retry created %d requests, want 1", pendingRequests)
	}
	if _, err := fixture.service.GetPolicy(ctx, fixture.actor, fixture.orgID, "wildcard-reader"); !errors.Is(err, iam.ErrNotFound) {
		t.Fatalf("pending approval wrote the Policy: %v", err)
	}
	if _, err := fixture.approvals.Decide(ctx, fixture.orgID, outcome.ApprovalID, "user-a", true, "self"); !errors.Is(err, approvals.ErrSelfApproval) {
		t.Fatalf("self approval error = %v, want ErrSelfApproval", err)
	}
	if _, err := fixture.approvals.Decide(ctx, fixture.orgID, outcome.ApprovalID, "user-b", true, "independent"); err != nil {
		t.Fatalf("independent approval: %v", err)
	}
	handler := iam.NewApprovalResumeHandler(fixture.service, fixture.approvals)
	payload, err := json.Marshal(types.ApprovalPayload{OrgID: fixture.orgID, ApprovalID: outcome.ApprovalID, State: types.ApprovalStateApproved})
	if err != nil {
		t.Fatal(err)
	}
	if err := handler.Handle(ctx, &types.OutboxEvent{EventType: types.EventApprovalDecided, Payload: payload}); err != nil {
		t.Fatalf("approval resume: %v", err)
	}
	status, err := fixture.service.Reconciliation(ctx, fixture.actor, fixture.orgID)
	if err != nil || status.DesiredPolicyRevision != fixture.revision+1 || status.State != iam.ProjectionPending {
		t.Fatalf("resumed reconciliation = %+v, %v", status, err)
	}
	if _, err := fixture.service.GetPolicy(ctx, fixture.actor, fixture.orgID, "wildcard-reader"); err != nil {
		t.Fatalf("approved Policy was not applied: %v", err)
	}
	var approvalID string
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT payload->>'approvalId' FROM audit_events WHERE org_id=$1 AND action='iam.apply' ORDER BY id DESC LIMIT 1`, fixture.orgID).Scan(&approvalID); err != nil {
		t.Fatal(err)
	}
	if approvalID != outcome.ApprovalID {
		t.Fatalf("apply audit approvalId = %q, want %q", approvalID, outcome.ApprovalID)
	}
}
