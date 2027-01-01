//go:build integration

package adoption

import (
	"context"
	"testing"
	"time"
)

func TestExplicitBackfillDoesNotResumeLiveCursor(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if _, err := store.database.Pool.Exec(ctx, `INSERT INTO audit_events
		(id,org_id,actor,actor_class,action,object_type,object_id,created_at) VALUES
		('10000000-0000-0000-0000-000000000001','org:a','recent','human','deploy.requested','resource_instance','recent',$1)`, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	incremental, err := store.Backfill(ctx, BackfillRequest{From: now.Add(-2 * time.Hour), To: now, Batch: 10, MaxBatches: 10, UseIncrementalCursor: true})
	if err != nil || !incremental.Complete || incremental.Facts != 1 {
		t.Fatalf("incremental priming = %+v err=%v", incremental, err)
	}
	if _, err := store.database.Pool.Exec(ctx, `INSERT INTO audit_events
		(id,org_id,actor,actor_class,action,object_type,object_id,created_at) VALUES
		('10000000-0000-0000-0000-000000000002','org:a','older','human','deploy.requested','resource_instance','older',$1)`, now.Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	historical, err := store.Backfill(ctx, BackfillRequest{From: now.Add(-25 * time.Hour), To: now, Batch: 10, MaxBatches: 10})
	if err != nil || !historical.Complete || historical.Facts != 1 {
		t.Fatalf("explicit historical backfill = %+v err=%v, want the older row rather than live-cursor resume", historical, err)
	}
}

func TestRepeatedBackfillRecoversOutOfOrderCommit(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	before := time.Now().UTC().Add(-time.Hour)
	writer, err := store.database.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback(ctx) }()
	if _, err := writer.Exec(ctx, `INSERT INTO audit_events
		(id,org_id,actor,actor_class,action,object_type,object_id) VALUES
		('20000000-0000-0000-0000-000000000001','org:a','first','human','deploy.requested','resource_instance','first')`); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if _, err := store.database.Pool.Exec(ctx, `INSERT INTO audit_events
		(id,org_id,actor,actor_class,action,object_type,object_id) VALUES
		('20000000-0000-0000-0000-000000000002','org:a','second','human','deploy.requested','resource_instance','second')`); err != nil {
		t.Fatal(err)
	}
	request := BackfillRequest{From: before, To: time.Now().UTC().Add(time.Hour), Batch: 10, MaxBatches: 10}
	result, err := store.Backfill(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Complete || result.Facts != 1 {
		t.Fatalf("initial bounded reconciliation = %+v, want the committed row", result)
	}
	if err := writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	result, err = store.Backfill(ctx, request)
	if err != nil || !result.Complete {
		t.Fatalf("post-commit backfill = %+v err=%v", result, err)
	}
	var facts int
	if err := store.database.Pool.QueryRow(ctx, `SELECT count(*) FROM adoption_activity_facts
		WHERE fact_key IN ('audit:20000000-0000-0000-0000-000000000001:user','audit:20000000-0000-0000-0000-000000000002:user')`).Scan(&facts); err != nil {
		t.Fatal(err)
	}
	if facts != 2 {
		t.Errorf("canonical facts after commit = %d, want both out-of-order writers", facts)
	}
}

func TestIncrementalBackfillPersistsOutboxCursor(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if _, err := store.database.Pool.Exec(ctx, `INSERT INTO outbox (org_id,event_type,payload,occurred_at)
		VALUES ('org:a','cluster.registered','{"orgId":"org:a","clusterId":"cluster-a"}',$1)`, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	result, err := store.Backfill(ctx, BackfillRequest{From: now.Add(-2 * time.Hour), To: now,
		Batch: 10, MaxBatches: 10, UseIncrementalCursor: true})
	if err != nil || !result.Complete || result.Facts != 1 {
		t.Fatalf("incremental outbox backfill = %+v err=%v", result, err)
	}
	var cursorID string
	if err := store.database.Pool.QueryRow(ctx, `SELECT cursor_id FROM adoption_ingest_cursors
		WHERE source_name='outbox'`).Scan(&cursorID); err != nil {
		t.Fatalf("outbox live cursor was not persisted: %v", err)
	}
	if cursorID == "" {
		t.Fatal("outbox live cursor is empty")
	}
}
