//go:build integration

package adoption

import (
	"context"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
)

func newAdoptionDatabase(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatalf("create migrated database: %v", err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations (id,slug,display_name,keycloak_org_id) VALUES
		('org:a','a','A','kc-a'),('org:b','b','B','kc-b')`); err != nil {
		t.Fatal(err)
	}
	return NewStore(database)
}

func TestRollingAggregationUsesIndependentInstanceDistinctUsers(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	asOf := time.Date(2026, time.January, 15, 12, 5, 0, 0, time.UTC)
	facts := []Fact{
		{Key: "activity:a:shared", OrgID: "org:a", ActorSubject: "shared", Kind: FactUserActivity, OccurredAt: asOf.Add(-65 * time.Minute), Source: "server_activity", SourceReference: "a", AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion},
		{Key: "activity:b:shared", OrgID: "org:b", ActorSubject: "shared", Kind: FactUserActivity, OccurredAt: asOf.Add(-64 * time.Minute), Source: "server_activity", SourceReference: "b", AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion},
		{Key: "audit:alice", OrgID: "org:a", ActorSubject: "alice", Kind: FactUserActivity, Feature: FeatureApprovals, OccurredAt: asOf.Add(-63 * time.Minute), Source: "audit_hot", SourceReference: "alice", AttributionSource: "audit_event_time_ownership", RuleVersion: RuleVersion},
		{Key: "login:shared", OrgID: "org:b", ActorSubject: "shared", Kind: FactLogin, OccurredAt: asOf.Add(-62 * time.Minute), Source: "server_activity", SourceReference: "login", AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion},
		{Key: "managed:b", OrgID: "org:b", Kind: FactManagedOperation, ClusterID: "cluster-b", OccurredAt: asOf.Add(-61 * time.Minute), Source: "audit_hot", SourceReference: "managed-b", AttributionSource: "audit_event_time_ownership", RuleVersion: RuleVersion},
		{Key: "managed:a:start", OrgID: "org:a", Kind: FactManagedOperation, ClusterID: "cluster-a", OccurredAt: asOf.Add(-24 * time.Hour), Source: "outbox", SourceReference: "managed-a-start", AttributionSource: "outbox_workflow_ownership", RuleVersion: RuleVersion},
		{Key: "managed:a:before", OrgID: "org:a", Kind: FactManagedOperation, ClusterID: "cluster-c", OccurredAt: asOf.Add(-24*time.Hour - time.Nanosecond), Source: "outbox", SourceReference: "managed-a-before", AttributionSource: "outbox_workflow_ownership", RuleVersion: RuleVersion},
		{Key: "managed:a:end", OrgID: "org:a", Kind: FactManagedOperation, ClusterID: "cluster-a", OccurredAt: asOf, Source: "outbox", SourceReference: "managed-a-end", AttributionSource: "outbox_workflow_ownership", RuleVersion: RuleVersion},
	}
	for _, fact := range facts {
		if _, err := store.RecordFact(ctx, fact); err != nil {
			t.Fatalf("RecordFact(%s): %v", fact.Key, err)
		}
	}
	// A duplicate canonical fact must not change bucket/login counts.
	if _, err := store.RecordFact(ctx, facts[3]); err != nil {
		t.Fatal(err)
	}
	if err := store.Refresh(ctx, asOf); err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	assertions := []struct {
		scope      string
		orgID      string
		users      int64
		logins     int64
		activeOrgs int64
		clusters   int64
	}{
		{scope: ScopeOrganization, orgID: "org:a", users: 2, activeOrgs: 1, clusters: 1},
		{scope: ScopeOrganization, orgID: "org:b", users: 1, logins: 1, activeOrgs: 1, clusters: 1},
		{scope: ScopeInstance, users: 2, logins: 1, activeOrgs: 2, clusters: 2},
	}
	for _, assertion := range assertions {
		got, err := store.Snapshot(ctx, assertion.scope, assertion.orgID, Window24h, asOf)
		if err != nil {
			t.Fatalf("Snapshot(%s,%s): %v", assertion.scope, assertion.orgID, err)
		}
		if got.ActiveUsers != assertion.users || got.Logins != assertion.logins || got.ActiveOrganizations != assertion.activeOrgs || got.ActivelyManagedClusters != assertion.clusters {
			t.Errorf("Snapshot(%s,%s) = %+v, want users=%d logins=%d orgs=%d clusters=%d", assertion.scope, assertion.orgID, got, assertion.users, assertion.logins, assertion.activeOrgs, assertion.clusters)
		}
	}
}
