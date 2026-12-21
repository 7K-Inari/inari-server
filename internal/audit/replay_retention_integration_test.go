//go:build integration

package audit_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/types"
)

func TestReplayAfterTotalDeliveryStateLoss(t *testing.T) {
	ctx := context.Background()
	database := workerDB(t)
	recorder := &workerRecorder{}
	worker := newWorker(t, database, []audit.NamedHandler{recorder.handler("replay-worker", types.EventTenantCreated)}, audit.WithWorkerBatch(1))
	first := appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"event": "first"})
	second := appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"event": "second"})
	for i := 0; i < 2; i++ {
		if _, err := worker.DeliverOnce(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if recorder.count() != 2 {
		t.Fatalf("initial calls = %d, want 2", recorder.count())
	}
	if _, err := database.Pool.Exec(ctx, `DELETE FROM outbox_deliveries`); err != nil {
		t.Fatal(err)
	}
	result, err := worker.ReplayAll(ctx, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if result.Selected != 2 || result.Requeued != 2 || result.ActiveSkipped != 0 {
		t.Fatalf("replay result = %+v", result)
	}
	for i := 0; i < 2; i++ {
		if _, err := worker.DeliverOnce(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if recorder.count() != 4 || recorder.events[2].ID != first || recorder.events[3].ID != second {
		t.Fatalf("replayed events = %+v", recorder.events)
	}
}

func TestReplaySkipsActiveClaimAndFencesStaleOutcome(t *testing.T) {
	ctx := context.Background()
	database := workerDB(t)
	recorder := &workerRecorder{}
	worker := newWorker(t, database, []audit.NamedHandler{recorder.handler("active-replay-worker", types.EventTenantCreated)})
	id := appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"event": "active"})
	store := audit.NewDeliveryStore(database)
	if _, err := store.Provision(ctx, "active-replay-worker", []string{types.EventTenantCreated}, 1); err != nil {
		t.Fatal(err)
	}
	claims, err := store.Claim(ctx, "active-replay-worker", "owner", 1, time.Minute)
	if err != nil || len(claims) != 1 {
		t.Fatalf("claim = %v, %v", claims, err)
	}
	result, err := worker.Replay(ctx, audit.ReplayRequest{EventIDs: []int64{id}, Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if result.Selected != 1 || result.ActiveSkipped != 1 || result.Requeued != 0 {
		t.Fatalf("active replay result = %+v", result)
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE outbox_deliveries SET lease_expires_at=now()-interval '1 second' WHERE outbox_event_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	result, err = worker.Replay(ctx, audit.ReplayRequest{EventIDs: []int64{id}, Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if result.Requeued != 1 {
		t.Fatalf("expired replay result = %+v", result)
	}
	applied, err := store.Complete(ctx, claims[0], audit.OutcomeDelivered, "", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if applied {
		t.Fatal("stale claim completed replayed delivery")
	}
}

func TestReplayValidationAndDeadLetter(t *testing.T) {
	ctx := context.Background()
	database := workerDB(t)
	recorder := &workerRecorder{fn: func(context.Context, *types.OutboxEvent) error { return audit.Permanent(errors.New("poison")) }}
	worker := newWorker(t, database, []audit.NamedHandler{recorder.handler("dead-replay-worker", types.EventTenantCreated)})
	if _, err := worker.Replay(ctx, audit.ReplayRequest{Limit: 1}); err == nil {
		t.Fatal("unbounded replay without explicit All succeeded")
	}
	id := appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"event": "dead"})
	if _, err := worker.DeliverOnce(ctx); err != nil {
		t.Fatal(err)
	}
	recorder.fn = nil
	result, err := worker.Replay(ctx, audit.ReplayRequest{EventIDs: []int64{id}, Limit: 1})
	if err != nil || result.Requeued != 1 {
		t.Fatalf("dead-letter replay = %+v, %v", result, err)
	}
	if _, err := worker.DeliverOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if recorder.count() != 2 {
		t.Fatalf("calls after dead-letter replay = %d, want 2", recorder.count())
	}
}

func TestRetentionPreservesActiveAndDeletesTerminalAtomically(t *testing.T) {
	ctx := context.Background()
	database := workerDB(t)
	recorder := &workerRecorder{}
	worker := newWorker(t, database, []audit.NamedHandler{recorder.handler("retention-worker", types.EventTenantCreated)})
	oldTerminal := appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"state": "terminal"})
	if _, err := worker.DeliverOnce(ctx); err != nil {
		t.Fatal(err)
	}
	oldPending := appendWorkerEvent(t, ctx, database, types.EventTeamCreated, map[string]string{"state": "unsubscribed"})
	_ = oldPending
	oldRetry := appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"state": "retry"})
	if _, err := database.Pool.Exec(ctx, `INSERT INTO outbox_deliveries(outbox_event_id,handler_name,status,next_attempt_at)
		VALUES($1,'retention-worker','retry',now()+interval '1 hour')`, oldRetry); err != nil {
		t.Fatal(err)
	}
	cutoff := time.Now().Add(time.Hour)
	result, err := worker.Prune(ctx, audit.RetentionPolicy{Before: cutoff, Batch: 10})
	if err != nil {
		t.Fatal(err)
	}
	if result.Deleted != 2 || result.SkippedActive != 1 {
		t.Fatalf("retention result = %+v, want two deletions and one active skip", result)
	}
	var terminalExists, retryExists bool
	if err := database.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM outbox WHERE id=$1),EXISTS(SELECT 1 FROM outbox WHERE id=$2)`, oldTerminal, oldRetry).Scan(&terminalExists, &retryExists); err != nil {
		t.Fatal(err)
	}
	if terminalExists || !retryExists {
		t.Fatalf("terminal exists=%t retry exists=%t", terminalExists, retryExists)
	}
	var deliveryCount int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox_deliveries WHERE outbox_event_id=$1`, oldTerminal).Scan(&deliveryCount); err != nil {
		t.Fatal(err)
	}
	if deliveryCount != 0 {
		t.Fatalf("terminal delivery rows survived cascade: %d", deliveryCount)
	}
	if n, err := worker.DeliverOnce(ctx); err != nil || n != 0 {
		t.Fatalf("retained terminal history was replayed: n=%d err=%v", n, err)
	}
}
