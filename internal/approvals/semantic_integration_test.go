//go:build integration

package approvals

import (
	"context"
	"errors"
	"testing"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/7K-Inari/inari-server/internal/types"
)

type semanticApprovalAuthorizer struct {
	allowed bool
	checks  []authz.CheckRequest
}

func (a *semanticApprovalAuthorizer) Check(_ context.Context, request authz.CheckRequest) (bool, error) {
	a.checks = append(a.checks, request)
	return a.allowed, nil
}
func (a *semanticApprovalAuthorizer) BatchCheck(context.Context, authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
	return nil, errors.New("unexpected BatchCheck")
}

type semanticApprovalItems struct{}

func (semanticApprovalItems) GetItemByID(context.Context, string) (*types.CatalogItem, error) {
	return &types.CatalogItem{ApprovalPolicy: types.ApprovalPolicyPeer}, nil
}

type semanticPlatformChecker struct{ allowed bool }

func (c semanticPlatformChecker) Check(context.Context, string, string, string) (bool, error) {
	return c.allowed, nil
}

func TestSemanticDecisionUsesExactRequestWithoutLegacyRoles(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES('org:acme','acme','Acme','kc-acme');
		INSERT INTO approval_requests(id,org_id,version,spec,requester) VALUES
		('11111111-1111-4111-8111-111111111111','org:acme','v1','{}','user:requester'),
		('22222222-2222-4222-8222-222222222222','org:acme','v1','{}','user:requester')`); err != nil {
		t.Fatal(err)
	}
	authorizer := &semanticApprovalAuthorizer{allowed: true}
	svc, err := NewSemanticService(NewService(database, NewStore(database), audit.NewStore(), nil, semanticApprovalItems{}), authorizer)
	if err != nil {
		t.Fatal(err)
	}
	decided, err := svc.Decide(ctx, "org:acme", "11111111-1111-4111-8111-111111111111", "approver", true, "ok")
	if err != nil || decided.State != types.ApprovalStateApproved {
		t.Fatalf("semantic Decide = %+v, %v", decided, err)
	}
	if len(authorizer.checks) != 1 || authorizer.checks[0].Action != "approvals.requests.decide" || authorizer.checks[0].Resource.Kind != "approval_request" || authorizer.checks[0].Resource.ID != "11111111-1111-4111-8111-111111111111" {
		t.Fatalf("decision checks = %+v", authorizer.checks)
	}
	authorizer.allowed = false
	var before int
	if err := database.Pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_events)+(SELECT count(*) FROM outbox)`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Decide(ctx, "org:acme", "22222222-2222-4222-8222-222222222222", "approver", true, "ok"); !errors.Is(err, ErrApproverRole) {
		t.Fatalf("denied Decide = %v, want approver role", err)
	}
	var after int
	if err := database.Pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_events)+(SELECT count(*) FROM outbox)`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("denied decision produced side effects: before=%d after=%d", before, after)
	}
}

func TestSemanticLifecycleDecisionKeepsPlatformBreakGlassSeparate(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES('org:acme','acme','Acme','kc-acme');
		INSERT INTO approval_requests(id,org_id,version,spec,requester,action) VALUES
		('33333333-3333-4333-8333-333333333333','org:acme','','{}','user:requester','tenant_zone.decommission')`); err != nil {
		t.Fatal(err)
	}
	authorizer := &semanticApprovalAuthorizer{allowed: false}
	svc, err := NewSemanticService(NewService(database, NewStore(database), audit.NewStore(), nil, semanticApprovalItems{}).WithPlatformChecker(semanticPlatformChecker{allowed: true}), authorizer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Decide(ctx, "org:acme", "33333333-3333-4333-8333-333333333333", "platform-admin", true, "ok"); err != nil {
		t.Fatalf("platform lifecycle decision: %v", err)
	}
	if len(authorizer.checks) != 0 {
		t.Fatalf("platform break glass incorrectly used tenant semantic fallback: %+v", authorizer.checks)
	}
}
