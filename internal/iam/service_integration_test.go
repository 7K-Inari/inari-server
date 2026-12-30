//go:build integration

package iam

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
)

type integrationActionChecker struct {
	allowed map[authz.Action]bool
}

func (c integrationActionChecker) Check(_ context.Context, request authz.CheckRequest) (bool, error) {
	if request.Subject.OrgID != request.OrgID || request.Resource.OrgID != request.OrgID || request.Resource.Kind != "organization" {
		return false, nil
	}
	if len(c.allowed) == 0 {
		return true, nil
	}
	return c.allowed[request.Action], nil
}

func newServiceIntegrationFixture(t *testing.T, checker ActionChecker) (*iamStoreFixture, *Service, int64) {
	t.Helper()
	fixture := newIAMStoreFixture(t)
	orgID := fixture.orgs[0]
	resolver, err := NewSQLResourceResolver(fixture.database.Pool, DefaultResolverLimits())
	if err != nil {
		t.Fatal(err)
	}
	seeded, err := fixture.store.SeedDefaultsAtomic(context.Background(), orgID, resolver)
	if err != nil {
		t.Fatalf("SeedDefaultsAtomic: %v", err)
	}
	if _, err := fixture.database.Pool.Exec(context.Background(), `INSERT INTO team_memberships(org_id,team_id,user_id) VALUES ($1,$2,'user-a')`, orgID, fixture.teamIDs[orgID]["org-admins"]); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(fixture.database, checker, PlatformCuratorFunc(func(context.Context, string) (bool, error) { return false, nil }))
	if err != nil {
		t.Fatal(err)
	}
	return fixture, service, seeded.Revision
}

func TestServicePlanApplyCommitsReviewedStateAndEvents(t *testing.T) {
	fixture, service, revision := newServiceIntegrationFixture(t, integrationActionChecker{})
	ctx := context.Background()
	orgID := fixture.orgs[0]
	actor := Actor{UserID: "user-a", Source: "integration"}
	plan, err := service.Plan(ctx, actor, PlanRequest{
		OrgID: orgID, ExpectedRevision: &revision,
		Bundle: Bundle{RoleBindings: []RoleBinding{{
			DocumentMeta: DocumentMeta{OrgID: orgID, Name: "backup-admin"}, RoleRef: "admin",
			Subjects: []Subject{{Kind: SubjectUser, Name: "user-b"}},
		}}},
	})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if plan.ExpectedPolicySetRevision != revision || !plan.Guardrail.Allowed || len(plan.DocumentChanges) != 1 {
		t.Fatalf("Plan = %+v", plan)
	}
	outcome, err := service.Apply(ctx, actor, plan, "apply-backup-admin-v1")
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if outcome.Revision != revision+1 || outcome.PlanHash != plan.PlanHash || outcome.ProjectionState != ProjectionPending {
		t.Fatalf("Apply outcome = %+v", outcome)
	}
	stored, err := fixture.store.GetRoleBinding(ctx, orgID, "backup-admin")
	if err != nil || stored.ActiveVersion != 1 || stored.Origin != OriginCustom || !stored.Active {
		t.Fatalf("stored RoleBinding = %+v, %v", stored, err)
	}
	status, err := fixture.store.GetProjectionStatus(ctx, orgID)
	if err != nil {
		t.Fatal(err)
	}
	if status.DesiredPolicyRevision != outcome.Revision || status.AppliedPolicyRevision != 0 ||
		status.DesiredDocumentHash != plan.DocumentHash || status.DesiredSelectorHash != plan.SelectorHash ||
		status.DesiredPublicationHash != plan.PublicationHash || status.State != ProjectionPending {
		t.Fatalf("projection status = %+v", status)
	}
	var auditCount, outboxCount int
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM audit_events WHERE org_id=$1 AND action IN ('iam.apply','iam.role_binding.applied','iam.projection.requested')),
		(SELECT count(*) FROM outbox WHERE org_id=$1 AND event_type IN ('iam.role_binding.applied','iam.projection.requested'))`, orgID).Scan(&auditCount, &outboxCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 3 || outboxCount != 2 {
		t.Fatalf("transactional event counts = audit %d, outbox %d; want 3 and 2", auditCount, outboxCount)
	}
	var payload []byte
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT payload FROM audit_events WHERE org_id=$1 AND action='iam.apply'`, orgID).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var decoded applyEventPayload
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.PlanHash != plan.PlanHash || decoded.Revision != outcome.Revision || decoded.IdempotencyKey != "apply-backup-admin-v1" || decoded.DocumentHash != plan.DocumentHash {
		t.Fatalf("audit payload = %+v", decoded)
	}
}
