//go:build integration

package adoption

import (
	"context"
	"testing"
	"time"
)

func TestCoverageGapsAffectOnlyOverlappingAuthorizedScopes(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	asOf := time.Date(2026, time.January, 15, 12, 5, 0, 0, time.UTC)
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_refresh_state SET coverage_start=$1 WHERE id=1`, asOf.Add(-31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.Refresh(ctx, asOf); err != nil {
		t.Fatal(err)
	}
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_refresh_state SET last_success_at=$1,source_watermark=$1 WHERE id=1`, asOf); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordCoverageGap(ctx, "gap:a", "org:a", asOf.Add(-time.Hour), "activity_recording_failed"); err != nil {
		t.Fatal(err)
	}
	service := NewService(store, nil)
	service.now = func() time.Time { return asOf.Add(time.Minute) }
	view, err := service.Snapshot(ctx, ScopeOrganization, "org:a", Window24h)
	if err != nil {
		t.Fatal(err)
	}
	if view.ActiveUsers.Status != "unknown" || view.ActiveUsers.Reason != "activity_recording_failed" {
		t.Fatalf("organization with coverage gap = %+v", view.ActiveUsers)
	}
	other, err := service.Snapshot(ctx, ScopeOrganization, "org:b", Window24h)
	if err != nil {
		t.Fatal(err)
	}
	if other.ActiveUsers.Status != "ok" {
		t.Fatalf("unrelated organization inherited coverage gap: %+v", other.ActiveUsers)
	}
	instance, err := service.Snapshot(ctx, ScopeInstance, "", Window24h)
	if err != nil {
		t.Fatal(err)
	}
	if instance.ActiveUsers.Status != "unknown" || instance.ActiveUsers.Reason != "activity_recording_failed" {
		t.Fatalf("instance did not include organization coverage gap: %+v", instance.ActiveUsers)
	}
}

func TestIncompletePreviousSnapshotsMakeCountAndRateTrendsUnknown(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	asOf := time.Date(2026, time.January, 15, 12, 5, 0, 0, time.UTC)
	previous := asOf.Add(-24 * time.Hour)
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_refresh_state SET coverage_start=$1 WHERE id=1`, asOf.Add(-61*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordFact(ctx, Fact{Key: "trend-current", OrgID: "org:a", ActorSubject: "subject", Kind: FactUserActivity,
		Feature: FeatureDeployments, OccurredAt: asOf.Add(-time.Hour), Source: "server_activity", SourceReference: "current", AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion}); err != nil {
		t.Fatal(err)
	}
	if err := store.Refresh(ctx, previous); err != nil {
		t.Fatal(err)
	}
	if err := store.Refresh(ctx, asOf); err != nil {
		t.Fatal(err)
	}
	states := []FeatureState{{OrgID: "org:a", Feature: FeatureDeployments, Enabled: true, Configured: true}}
	if err := store.PublishFeatureStates(ctx, previous, states); err != nil {
		t.Fatal(err)
	}
	if err := store.PublishFeatureStates(ctx, asOf, states); err != nil {
		t.Fatal(err)
	}
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_refresh_state SET last_success_at=$1,source_watermark=$1 WHERE id=1`, asOf); err != nil {
		t.Fatal(err)
	}
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_rolling_aggregates SET complete=FALSE
		WHERE scope='organization' AND org_id='org:a' AND window_key='24h' AND as_of=$1`, previous); err != nil {
		t.Fatal(err)
	}
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_feature_rolling SET complete=FALSE
		WHERE scope='organization' AND org_id='org:a' AND window_key='24h' AND feature='deployments' AND as_of=$1`, previous); err != nil {
		t.Fatal(err)
	}
	service := NewService(store, nil)
	service.now = func() time.Time { return asOf.Add(time.Minute) }
	view, err := service.Snapshot(ctx, ScopeOrganization, "org:a", Window24h)
	if err != nil {
		t.Fatal(err)
	}
	if view.ActiveUsers.Trend.Status != "unknown" || view.ActiveUsers.Trend.Reason != "insufficient_history" {
		t.Fatalf("incomplete previous count trend = %+v", view.ActiveUsers.Trend)
	}
	feature := findFeatureMetric(view.Features, FeatureDeployments)
	if feature.Rate.Status != "ok" || feature.Rate.Trend.Status != "unknown" || feature.Rate.Trend.Reason != "insufficient_history" {
		t.Fatalf("incomplete previous feature trend = %+v", feature.Rate)
	}
}
