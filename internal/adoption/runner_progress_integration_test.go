//go:build integration

package adoption

import (
	"context"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/planlimits"
)

func TestRunnerReconciliationRecoversEventBehindLiveCursor(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if _, err := store.database.Pool.Exec(ctx, `INSERT INTO audit_events
		(id,org_id,actor,actor_class,action,object_type,object_id,created_at) VALUES
		('30000000-0000-0000-0000-000000000001','org:a','recent','human','deploy.requested','resource_instance','recent',$1)`, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	service := NewService(store, planlimits.NewEvaluator(planlimits.UnlimitedProvider{}, ""))
	service.now = func() time.Time { return now }
	runner := NewRunner(store, service, time.Minute, 10)
	runner.now = func() time.Time { return now }
	if err := runner.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	// This committed event is older than the live high-water mark, so only the
	// independent full-window reconciliation cycle can discover it.
	if _, err := store.database.Pool.Exec(ctx, `INSERT INTO audit_events
		(id,org_id,actor,actor_class,action,object_type,object_id,created_at) VALUES
		('30000000-0000-0000-0000-000000000002','org:a','older','human','deploy.requested','resource_instance','older',$1)`, now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := runner.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	var facts int
	if err := store.database.Pool.QueryRow(ctx, `SELECT count(*) FROM adoption_activity_facts
		WHERE fact_key IN ('audit:30000000-0000-0000-0000-000000000001:user','audit:30000000-0000-0000-0000-000000000002:user')`).Scan(&facts); err != nil {
		t.Fatal(err)
	}
	if facts != 2 {
		t.Errorf("facts after reconciliation = %d, want both sides of the live cursor", facts)
	}
}

func TestRunnerResumesBoundedSourceProgress(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if _, err := store.database.Pool.Exec(ctx, `INSERT INTO audit_events
		(id,org_id,actor,actor_class,action,object_type,object_id,created_at)
		SELECT gen_random_uuid(),'org:a','user-'||g,'human','deploy.requested','resource_instance','instance-'||g,$1::timestamptz+(g*interval '1 second')
		FROM generate_series(1,105) g`, now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	service := NewService(store, planlimits.NewEvaluator(planlimits.UnlimitedProvider{}, ""))
	service.now = func() time.Time { return now }
	runner := NewRunner(store, service, time.Minute, 1)
	runner.now = func() time.Time { return now }
	if err := runner.RunOnce(ctx); err == nil {
		t.Fatal("first bounded pass unexpectedly completed all 105 source batches")
	}
	if err := runner.RunOnce(ctx); err != nil {
		t.Fatalf("second pass did not resume persisted source progress: %v", err)
	}
	var facts int
	if err := store.database.Pool.QueryRow(ctx, `SELECT count(*) FROM adoption_activity_facts`).Scan(&facts); err != nil {
		t.Fatal(err)
	}
	if facts != 105 {
		t.Errorf("canonical facts after resumed passes = %d, want 105", facts)
	}
	state, err := store.RefreshState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if state.SourceWatermark == nil {
		t.Error("successful resumed pass did not publish a source watermark")
	}
}
