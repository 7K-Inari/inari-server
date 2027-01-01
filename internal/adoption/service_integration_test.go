//go:build integration

package adoption

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestServiceFreshnessRatesTrendsReachAndDORA(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	asOf := time.Date(2026, time.January, 15, 12, 5, 0, 0, time.UTC)
	if _, err := store.RecordFact(ctx, Fact{Key: "activity", OrgID: "org:a", ActorSubject: "subject-a", Kind: FactUserActivity,
		OccurredAt: asOf.Add(-time.Hour), Source: "server_activity", SourceReference: "activity", AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordFact(ctx, Fact{Key: "deploy", OrgID: "org:a", Kind: FactManagedOperation, Feature: FeatureDeployments, ClusterID: "cluster-a",
		OccurredAt: asOf.Add(-time.Hour), Source: "outbox", SourceReference: "deploy", AttributionSource: "outbox_workflow_ownership", RuleVersion: RuleVersion}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_refresh_state SET coverage_start=$1 WHERE id=1`, asOf.Add(-61*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.Refresh(ctx, asOf.Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.Refresh(ctx, asOf); err != nil {
		t.Fatal(err)
	}
	states := []FeatureState{
		{OrgID: "org:a", Feature: FeatureDeployments, Enabled: true, Configured: true},
		{OrgID: "org:b", Feature: FeatureDeployments, Enabled: true, Configured: true},
		{OrgID: "org:a", Feature: FeatureApprovals, Enabled: false, Configured: false},
		{OrgID: "org:b", Feature: FeatureApprovals, Enabled: false, Configured: false},
		{OrgID: "org:a", Feature: FeatureFleetRollouts, Enabled: false, Configured: false},
		{OrgID: "org:b", Feature: FeatureFleetRollouts, Enabled: false, Configured: false},
	}
	if err := store.PublishFeatureStates(ctx, asOf.Add(-24*time.Hour), states); err != nil {
		t.Fatal(err)
	}
	if err := store.PublishFeatureStates(ctx, asOf, states); err != nil {
		t.Fatal(err)
	}
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_refresh_state SET coverage_start=$1,last_success_at=$2,source_watermark=$3 WHERE id=1`, asOf.Add(-61*24*time.Hour), asOf, asOf); err != nil {
		t.Fatal(err)
	}
	service := NewService(store, nil)
	service.now = func() time.Time { return asOf.Add(time.Minute) }
	view, err := service.Snapshot(ctx, ScopeOrganization, "org:a", Window24h)
	if err != nil {
		t.Fatal(err)
	}
	if view.Meta.RefreshStatus != "fresh" || view.ActiveUsers.Status != "ok" || view.ActiveUsers.Value == nil || *view.ActiveUsers.Value != 1 || !view.ActiveUsers.SmallCohort {
		t.Fatalf("fresh view = %+v", view)
	}
	if view.ActiveUsers.Trend.Status != "ok" || view.ActiveUsers.Trend.AbsoluteChange == nil || *view.ActiveUsers.Trend.AbsoluteChange != 1 || view.ActiveUsers.Trend.Reason != "zero_baseline" {
		t.Errorf("trend = %+v, want absolute +1 with zero baseline", view.ActiveUsers.Trend)
	}
	feature := findFeatureMetric(view.Features, FeatureDeployments)
	if feature.Rate.Status != "ok" || feature.Rate.Numerator != 1 || feature.Rate.Denominator != 1 || !feature.Used {
		t.Errorf("deployment feature = %+v, want 1/1 and used", feature)
	}
	if feature.Rate.Trend.Status != "ok" || feature.Rate.Trend.AbsoluteChangePercentagePoints == nil ||
		*feature.Rate.Trend.AbsoluteChangePercentagePoints != 100 || feature.Rate.Trend.Reason != "zero_baseline" {
		t.Errorf("deployment rate trend = %+v, want +100 percentage points with zero baseline", feature.Rate.Trend)
	}
	if got := findFeatureMetric(view.Features, FeatureApprovals); got.Rate.Status != "not_applicable" {
		t.Errorf("disabled feature = %+v, want not_applicable", got)
	}
	if err := store.RecordCoverageGap(ctx, "previous-only-gap", "org:a", asOf.Add(-25*time.Hour), "activity_recording_failed"); err != nil {
		t.Fatal(err)
	}
	view, err = service.Snapshot(ctx, ScopeOrganization, "org:a", Window24h)
	if err != nil {
		t.Fatal(err)
	}
	if view.ActiveUsers.Status != "ok" || view.ActiveUsers.Trend.Status != "unknown" || view.ActiveUsers.Trend.Reason != "insufficient_history" {
		t.Fatalf("previous-only gap did not suppress count trend: %+v", view.ActiveUsers)
	}
	feature = findFeatureMetric(view.Features, FeatureDeployments)
	if feature.Rate.Status != "ok" || feature.Rate.Trend.Status != "unknown" || feature.Rate.Trend.Reason != "insufficient_history" {
		t.Fatalf("previous-only gap did not suppress rate trend: %+v", feature.Rate)
	}
	reach, err := service.EvaluateReach(ctx, ScopeOrganization, "org:a", "active_users", Window24h)
	if err != nil {
		t.Fatal(err)
	}
	if reach.Value != 1 || reach.SourceQueryVersion != "reach.org.active_users.v1" || !reach.AggregateAsOf.Equal(asOf) {
		t.Errorf("Reach evaluation = %+v", reach)
	}
	dora, err := service.DORA(ctx, ScopeOrganization, "org:a", "2026-01")
	if err != nil {
		t.Fatal(err)
	}
	if dora.Status != "unknown" || dora.Reason != "no_reviewed_result" || dora.ChangeLeadTimeHours != nil || dora.Start.IsZero() || dora.End.IsZero() {
		t.Errorf("DORA view = %+v", dora)
	}

	service.now = func() time.Time { return asOf.Add(6 * time.Minute) }
	stale, err := service.Snapshot(ctx, ScopeOrganization, "org:a", Window24h)
	if err != nil {
		t.Fatal(err)
	}
	if stale.Meta.RefreshStatus != "stale" || stale.ActiveUsers.Status != "unknown" || stale.ActiveUsers.Value == nil || stale.ActiveUsers.Reason != "stale" {
		t.Errorf("stale view = %+v", stale)
	}
	if _, err := service.EvaluateReach(ctx, ScopeOrganization, "org:a", "active_users", Window24h); !errors.Is(err, ErrAggregateUnavailable) {
		t.Errorf("stale Reach error = %v, want ErrAggregateUnavailable", err)
	}
}

func findFeatureMetric(features []FeatureMetric, name string) FeatureMetric {
	for _, feature := range features {
		if feature.Feature == name {
			return feature
		}
	}
	return FeatureMetric{}
}
