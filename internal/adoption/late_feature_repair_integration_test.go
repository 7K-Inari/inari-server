//go:build integration

package adoption

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestLateFeatureRepairRestoresHistoricalRowsAndTrends(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	asOf := time.Date(2026, time.January, 15, 12, 5, 0, 0, time.UTC)
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_refresh_state SET coverage_start=$1 WHERE id=1`, asOf.Add(-61*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	states := []FeatureState{}
	for _, orgID := range []string{"org:a", "org:b"} {
		for _, feature := range []string{FeatureDeployments, FeatureApprovals, FeatureFleetRollouts} {
			states = append(states, FeatureState{OrgID: orgID, Feature: feature, Enabled: true, Configured: true})
		}
	}
	checkpoints := []time.Time{asOf.Add(-72 * time.Hour), asOf.Add(-48 * time.Hour), asOf.Add(-24 * time.Hour), asOf}
	for _, checkpoint := range checkpoints {
		if _, err := store.RefreshWithGeneration(ctx, checkpoint); err != nil {
			t.Fatal(err)
		}
		if err := store.PublishFeatureStates(ctx, checkpoint, states); err != nil {
			t.Fatal(err)
		}
		if err := store.PublishDaily(ctx, checkpoint, states); err != nil {
			t.Fatal(err)
		}
	}
	state, err := store.RefreshState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PublishRefreshSuccess(ctx, asOf, state.FactGeneration); err != nil {
		t.Fatal(err)
	}
	lateTimes := []time.Time{asOf.Add(-49 * time.Hour), asOf.Add(-25 * time.Hour), asOf.Add(-2 * time.Hour)}
	lateFacts := []Fact{}
	for _, occurredAt := range lateTimes {
		suffix := fmt.Sprintf("%d", occurredAt.Unix())
		lateFacts = append(lateFacts,
			Fact{Key: "late-deploy:" + suffix, OrgID: "org:a", Kind: FactManagedOperation, Feature: FeatureDeployments, ClusterID: "late-cluster-" + suffix,
				OccurredAt: occurredAt, Source: "outbox", SourceReference: "late-deploy:" + suffix, AttributionSource: "outbox_workflow_ownership", RuleVersion: RuleVersion},
			Fact{Key: "late-approval:" + suffix, OrgID: "org:a", ActorSubject: "late-approver", Kind: FactUserActivity, Feature: FeatureApprovals,
				OccurredAt: occurredAt, Source: "audit_hot", SourceReference: "late-approval:" + suffix, AttributionSource: "audit_event_time_ownership", RuleVersion: RuleVersion},
			Fact{Key: "late-fleet:" + suffix, OrgID: "org:a", Kind: FactManagedOperation, Feature: FeatureFleetRollouts,
				OccurredAt: occurredAt, Source: "audit_hot", SourceReference: "late-fleet:" + suffix, AttributionSource: "audit_event_time_ownership", RuleVersion: RuleVersion})
	}
	for _, fact := range lateFacts {
		inserted, err := store.RecordFact(ctx, fact)
		if err != nil || !inserted {
			t.Fatalf("RecordFact(%s) inserted=%t err=%v", fact.Key, inserted, err)
		}
	}
	repair := func() {
		generation, err := store.RefreshWithGeneration(ctx, asOf)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.PublishFeatureStates(ctx, asOf, states); err != nil {
			t.Fatal(err)
		}
		if err := store.PublishRefreshSuccess(ctx, asOf, generation); err != nil {
			t.Fatal(err)
		}
	}
	repair()
	for _, checkpoint := range checkpoints[1:3] {
		for _, feature := range []string{FeatureDeployments, FeatureApprovals, FeatureFleetRollouts} {
			for _, scope := range []struct{ name, orgID string }{{ScopeOrganization, "org:a"}, {ScopeInstance, ""}} {
				snapshot, err := store.FeatureSnapshot(ctx, scope.name, scope.orgID, feature, Window24h, checkpoint)
				if err != nil {
					t.Fatal(err)
				}
				if !snapshot.Complete || snapshot.UsingOrganizations != 1 {
					t.Fatalf("repaired %s/%s/%s at %s = %+v, want complete with using=1", scope.name, scope.orgID, feature, checkpoint, snapshot)
				}
			}
		}
	}
	for _, feature := range []string{FeatureDeployments, FeatureApprovals, FeatureFleetRollouts} {
		unaffected, err := store.FeatureSnapshot(ctx, ScopeOrganization, "org:b", feature, Window24h, asOf.Add(-24*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if !unaffected.Complete || unaffected.UsingOrganizations != 0 {
			t.Errorf("unaffected org:b %s = %+v", feature, unaffected)
		}
		oldest, err := store.FeatureSnapshot(ctx, ScopeOrganization, "org:a", feature, Window24h, checkpoints[0])
		if err != nil {
			t.Fatal(err)
		}
		if !oldest.Complete || oldest.UsingOrganizations != 0 {
			t.Errorf("out-of-range org:a %s = %+v", feature, oldest)
		}
	}
	service := NewService(store, nil)
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_refresh_state SET last_attempt_at=$1,last_success_at=$1,source_watermark=$1 WHERE id=1`, asOf); err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return asOf.Add(time.Minute) }
	view, err := service.Snapshot(ctx, ScopeOrganization, "org:a", Window24h)
	if err != nil {
		t.Fatal(err)
	}
	for _, feature := range []string{FeatureDeployments, FeatureApprovals, FeatureFleetRollouts} {
		metric := findFeatureMetric(view.Features, feature)
		if metric.Rate.Status != "ok" || metric.Rate.Numerator != 1 || metric.Rate.Trend.Status != "ok" || metric.Rate.Trend.AbsoluteChangePercentagePoints == nil ||
			*metric.Rate.Trend.AbsoluteChangePercentagePoints != 0 {
			t.Errorf("repaired %s rate/trend = %+v, want 1/1 and a valid zero-delta trend", feature, metric)
		}
	}
	rows, err := store.database.Pool.Query(ctx, `SELECT d.day,d.feature,d.using_organizations,
		COALESCE((SELECT sum(o.using_organizations) FROM adoption_feature_daily o
			WHERE o.scope='organization' AND o.day=d.day AND o.feature=d.feature AND o.as_of=d.as_of),0)
		FROM adoption_feature_daily d WHERE d.scope='instance' AND d.as_of IS NOT NULL ORDER BY d.day,d.feature`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var day time.Time
		var feature string
		var instance, summed int64
		if err := rows.Scan(&day, &feature, &instance, &summed); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		if instance != summed {
			rows.Close()
			t.Fatalf("instance daily %s/%s using=%d, org sum=%d", day, feature, instance, summed)
		}
	}
	rows.Close()
	before := lateFeatureRollingFingerprint(t, store)
	for _, fact := range lateFacts {
		inserted, err := store.RecordFact(ctx, fact)
		if err != nil || inserted {
			t.Fatalf("duplicate %s inserted=%t err=%v", fact.Key, inserted, err)
		}
	}
	repair()
	if after := lateFeatureRollingFingerprint(t, store); after != before {
		t.Fatal("duplicate late replay changed repaired feature rows")
	}
}

func lateFeatureRollingFingerprint(t *testing.T, store *Store) string {
	t.Helper()
	rows, err := store.database.Pool.Query(context.Background(), `SELECT scope,org_id,window_key,feature,as_of,
		eligible_organizations,configured_organizations,using_organizations,complete,coverage_start
		FROM adoption_feature_rolling ORDER BY scope,org_id,window_key,feature,as_of`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	values := []string{}
	for rows.Next() {
		var scope, orgID, window, feature string
		var asOf time.Time
		var eligible, configured, using int64
		var complete bool
		var coverage *time.Time
		if err := rows.Scan(&scope, &orgID, &window, &feature, &asOf, &eligible, &configured, &using, &complete, &coverage); err != nil {
			t.Fatal(err)
		}
		encoded, _ := json.Marshal([]any{scope, orgID, window, feature, asOf, eligible, configured, using, complete, coverage})
		values = append(values, string(encoded))
	}
	encoded, _ := json.Marshal(values)
	return string(encoded)
}
