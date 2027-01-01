//go:build integration

package adoption

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/planlimits"
)

func TestSnapshotWithoutRefreshReturnsCompleteUnknownMetrics(t *testing.T) {
	store := newAdoptionDatabase(t)
	service := NewService(store, nil)
	view, err := service.Snapshot(context.Background(), ScopeOrganization, "org:a", Window24h)
	if err != nil {
		t.Fatal(err)
	}
	if view.Meta.RefreshStatus != "unknown" || view.ActiveUsers.Status != "unknown" || view.Logins.Status != "unknown" ||
		view.Clusters.ActivelyManaged.Status != "unknown" || len(view.Features) != 3 {
		t.Fatalf("no-refresh view is malformed: %+v", view)
	}
	for _, feature := range view.Features {
		if feature.Rate.Status != "unknown" || feature.Rate.Reason == "" {
			t.Errorf("no-refresh feature = %+v, want unknown with reason", feature)
		}
	}
}

type failingPlanLimits struct{}

func (failingPlanLimits) Evaluate(ctx context.Context, orgID string) (planlimits.Evaluation, error) {
	return planlimits.Evaluation{}, errors.New("injected plan failure")
}

func TestRunnerFailureDoesNotPublishFreshPartialState(t *testing.T) {
	store := newAdoptionDatabase(t)
	now := time.Now().UTC()
	service := NewService(store, failingPlanLimits{})
	service.now = func() time.Time { return now }
	runner := NewRunner(store, service, time.Minute, 100)
	runner.now = func() time.Time { return now }
	if err := runner.RunOnce(context.Background()); err == nil {
		t.Fatal("runner succeeded with failing plan limits")
	}
	view, err := service.Snapshot(context.Background(), ScopeOrganization, "org:a", Window24h)
	if err != nil {
		t.Fatal(err)
	}
	if view.Meta.RefreshStatus != "unknown" || view.ActiveUsers.Status != "unknown" || len(view.Features) != 3 {
		t.Errorf("partial publication became fresh or malformed: %+v", view)
	}
}

func TestRepairPendingSurvivesFailedPublication(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	now := time.Now().UTC()
	oldWatermark := BucketStart(now).Add(-5 * time.Minute)
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_refresh_state SET
		coverage_start=$1,last_success_at=$2,source_watermark=$2,repair_pending=TRUE WHERE id=1`,
		oldWatermark.Add(-31*24*time.Hour), oldWatermark); err != nil {
		t.Fatal(err)
	}
	service := NewService(store, failingPlanLimits{})
	service.now = func() time.Time { return now }
	runner := NewRunner(store, service, time.Minute, 100)
	runner.now = func() time.Time { return now }
	if err := runner.RunOnce(ctx); err == nil {
		t.Fatal("runner succeeded with failing plan limits")
	}
	state, err := store.RefreshState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !state.RepairPending {
		t.Fatal("failed publication cleared repair_pending while old watermark remained visible")
	}
	if state.SourceWatermark == nil || !state.SourceWatermark.Equal(oldWatermark) {
		t.Errorf("watermark advanced during failed publication: %+v", state.SourceWatermark)
	}
}

func TestMissingFeatureSnapshotIsUnknownNotHandlerError(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	asOf := BucketStart(time.Now().UTC())
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_refresh_state SET coverage_start=$1 WHERE id=1`, asOf.Add(-31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.Refresh(ctx, asOf); err != nil {
		t.Fatal(err)
	}
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_refresh_state SET coverage_start=$1,last_success_at=$2,source_watermark=$2 WHERE id=1`, asOf.Add(-31*24*time.Hour), asOf); err != nil {
		t.Fatal(err)
	}
	service := NewService(store, nil)
	service.now = func() time.Time { return asOf.Add(time.Minute) }
	view, err := service.Snapshot(ctx, ScopeOrganization, "org:a", Window24h)
	if err != nil {
		t.Fatalf("missing feature rows returned handler error: %v", err)
	}
	if len(view.Features) != 3 {
		t.Fatalf("features = %+v, want three unknown features", view.Features)
	}
	for _, feature := range view.Features {
		if feature.Rate.Status != "unknown" || feature.Rate.Reason != "no_snapshot" {
			t.Errorf("missing feature row = %+v, want unknown/no_snapshot", feature)
		}
	}
}
