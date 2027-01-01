//go:build integration

package adoption

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestScopedRepairDoesNotConsumeUnrelatedOrganizationPresence(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	asOf := time.Date(2026, time.January, 15, 12, 5, 0, 0, time.UTC)
	generation, err := store.RefreshWithGeneration(ctx, asOf)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PublishRefreshSuccess(ctx, asOf, generation); err != nil {
		t.Fatal(err)
	}
	late := Fact{Key: "repair:a", OrgID: "org:a", ActorSubject: "a", Kind: FactUserActivity, OccurredAt: asOf.Add(-5 * time.Minute),
		Source: "server_activity", SourceReference: "repair:a", AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion}
	if _, err := store.RecordFact(ctx, late); err != nil {
		t.Fatal(err)
	}
	other := Fact{Key: "close:b", OrgID: "org:b", ActorSubject: "b", Kind: FactUserActivity, OccurredAt: asOf,
		Source: "server_activity", SourceReference: "close:b", AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion}
	if _, err := store.RecordFact(ctx, other); err != nil {
		t.Fatal(err)
	}
	next := asOf.Add(5 * time.Minute)
	// Simulate the former scoped-repair implementation running before the
	// normal close pass. It must not mark B's bucket present without B's member.
	if err := store.database.WithTx(ctx, func(tx pgx.Tx) error {
		return rebuildScopedMembership(ctx, tx, ScopeOrganization, "org:a", Window24h, next.Add(-24*time.Hour), next)
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Refresh(ctx, next); err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.Snapshot(ctx, ScopeOrganization, "org:b", Window24h, next)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.ActiveUsers != 1 {
		t.Fatalf("unrelated organization lost its closed bucket: %+v", snapshot)
	}
}

func TestRetentionPreservesLiveCheckpointsAndInvalidatesTruncatedHistory(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	now := time.Date(2026, time.January, 31, 0, 0, 0, 0, time.UTC)
	if _, err := store.RecordFact(ctx, Fact{Key: "live-member", OrgID: "org:a", ActorSubject: "live", Kind: FactUserActivity,
		OccurredAt: now.Add(-time.Hour), Source: "server_activity", SourceReference: "live", AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion}); err != nil {
		t.Fatal(err)
	}
	if err := store.Refresh(ctx, now); err != nil {
		t.Fatal(err)
	}
	historicalAsOf := now.Add(-10 * 24 * time.Hour)
	coverage := now.Add(-61 * 24 * time.Hour)
	if _, err := store.database.Pool.Exec(ctx, `INSERT INTO adoption_rolling_aggregates
		(scope,org_id,window_key,as_of,rule_version,active_users,logins,active_organizations,actively_managed_clusters,complete,coverage_start)
		VALUES ('organization','org:a','30d',$1,$2,0,0,0,0,TRUE,$3)`, historicalAsOf, RuleVersion, coverage); err != nil {
		t.Fatal(err)
	}
	if _, err := store.database.Pool.Exec(ctx, `INSERT INTO adoption_feature_rolling
		(scope,org_id,window_key,feature,as_of,rule_version,eligible_organizations,configured_organizations,using_organizations,complete,coverage_start)
		VALUES ('organization','org:a','30d','deployments',$1,$2,1,1,0,TRUE,$3)`, historicalAsOf, RuleVersion, coverage); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PruneRetention(ctx, now, 500); err != nil {
		t.Fatal(err)
	}
	var members int
	var lastAsOf *time.Time
	if err := store.database.Pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM adoption_window_members),
		(SELECT last_as_of FROM adoption_window_state WHERE window_key='24h')`).Scan(&members, &lastAsOf); err != nil {
		t.Fatal(err)
	}
	if members == 0 || lastAsOf == nil || !lastAsOf.Equal(now) {
		t.Fatalf("retention discarded live checkpoints: members=%d lastAsOf=%v", members, lastAsOf)
	}
	var rollingComplete, featureComplete bool
	if err := store.database.Pool.QueryRow(ctx, `SELECT
		(SELECT complete FROM adoption_rolling_aggregates WHERE org_id='org:a' AND window_key='30d' AND as_of=$1),
		(SELECT complete FROM adoption_feature_rolling WHERE org_id='org:a' AND window_key='30d' AND as_of=$1)`, historicalAsOf).
		Scan(&rollingComplete, &featureComplete); err != nil {
		t.Fatal(err)
	}
	if rollingComplete || featureComplete {
		t.Fatalf("detail-truncated history remained complete: rolling=%t feature=%t", rollingComplete, featureComplete)
	}
	state, err := store.RefreshState(ctx)
	if err != nil || state.DetailRetentionFloor == nil {
		t.Fatalf("detail retention floor was not published: %+v err=%v", state, err)
	}
}

func TestScopedOrganizationRepairSkipsInactiveOrganization(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	asOf := time.Date(2026, time.January, 15, 12, 5, 0, 0, time.UTC)
	if _, err := store.database.Pool.Exec(ctx, `UPDATE organizations SET status='deleting' WHERE id='org:a'`); err != nil {
		t.Fatal(err)
	}
	if err := store.database.WithTx(ctx, func(tx pgx.Tx) error {
		return publishOrganizationSnapshot(ctx, tx, "org:a", Window24h, asOf.Add(-24*time.Hour), asOf, true, nil)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Snapshot(ctx, ScopeOrganization, "org:a", Window24h, asOf); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("inactive organization repair published a row: %v", err)
	}
}

func TestRetentionTransitionsBucketsPrunedBehindLaggedCheckpoint(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	now := time.Date(2026, time.January, 31, 0, 0, 0, 0, time.UTC)
	staleAsOf := now.Add(-6 * 24 * time.Hour)
	factAt := now.Add(-35*24*time.Hour - time.Hour)
	if _, err := store.RecordFact(ctx, Fact{Key: "lagged-prune", OrgID: "org:a", ActorSubject: "lagged", Kind: FactUserActivity,
		OccurredAt: factAt, Source: "server_activity", SourceReference: "lagged", AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion}); err != nil {
		t.Fatal(err)
	}
	if err := store.Refresh(ctx, staleAsOf); err != nil {
		t.Fatal(err)
	}
	before, err := store.Snapshot(ctx, ScopeOrganization, "org:a", Window30d, staleAsOf)
	if err != nil || before.ActiveUsers != 1 {
		t.Fatalf("lagged fixture = %+v err=%v, want one represented user", before, err)
	}
	if _, err := store.PruneRetention(ctx, now, 500); err != nil {
		t.Fatal(err)
	}
	if err := store.Refresh(ctx, now); err != nil {
		t.Fatal(err)
	}
	after, err := store.Snapshot(ctx, ScopeOrganization, "org:a", Window30d, now)
	if err != nil {
		t.Fatal(err)
	}
	if after.ActiveUsers != 0 {
		t.Fatalf("pruned bucket left a phantom member: %+v", after)
	}
	var members int
	if err := store.database.Pool.QueryRow(ctx, `SELECT count(*) FROM adoption_window_members WHERE subject_key='lagged'`).Scan(&members); err != nil {
		t.Fatal(err)
	}
	if members != 0 {
		t.Fatalf("phantom membership rows after lagged retention = %d", members)
	}
}
