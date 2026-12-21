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

type recordingMetrics struct {
	outcomes  map[string]int
	retries   map[string]int
	backlogs  map[string]audit.BacklogSnapshot
	replay    map[string]int
	retention map[string]int
}

func newRecordingMetrics() *recordingMetrics {
	return &recordingMetrics{
		outcomes: map[string]int{}, retries: map[string]int{}, backlogs: map[string]audit.BacklogSnapshot{},
		replay: map[string]int{}, retention: map[string]int{},
	}
}
func (m *recordingMetrics) RecordDelivery(_ context.Context, handler string, outcome audit.DeliveryOutcome, _ time.Duration) {
	m.outcomes[handler+"/"+string(outcome)]++
}
func (m *recordingMetrics) RecordRetry(_ context.Context, handler string, reason audit.RetryReason) {
	m.retries[handler+"/"+string(reason)]++
}
func (m *recordingMetrics) RecordBacklog(_ context.Context, handler string, snapshot audit.BacklogSnapshot) {
	m.backlogs[handler] = snapshot
}
func (m *recordingMetrics) RecordReplay(_ context.Context, handler, result string, count int) {
	m.replay[handler+"/"+result] += count
}
func (m *recordingMetrics) RecordRetention(_ context.Context, result string, count int) {
	m.retention[result] += count
}
func (m *recordingMetrics) RecordListener(context.Context, string) {}

func TestWorkerModuleMetrics(t *testing.T) {
	ctx := context.Background()
	database := workerDB(t)
	metrics := newRecordingMetrics()
	recorder := &workerRecorder{}
	recorder.fn = func(context.Context, *types.OutboxEvent) error {
		if recorder.count() == 1 {
			return errors.New("temporary")
		}
		return nil
	}
	worker := newWorker(t, database, []audit.NamedHandler{recorder.handler("metric-worker", types.EventTenantCreated)},
		audit.WithWorkerMetrics(metrics), audit.WithJitterSource(func() float64 { return 0 }))
	id := appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"event": "metrics"})
	for i := 0; i < 2; i++ {
		if _, err := worker.DeliverOnce(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if metrics.outcomes["metric-worker/retry"] != 1 || metrics.outcomes["metric-worker/delivered"] != 1 || metrics.retries["metric-worker/handler_error"] != 1 {
		t.Fatalf("delivery metrics = %+v retries=%+v", metrics.outcomes, metrics.retries)
	}
	if metrics.backlogs["metric-worker"].Backlog != 0 {
		t.Fatalf("backlog after recovery = %+v", metrics.backlogs["metric-worker"])
	}
	if _, err := worker.Replay(ctx, audit.ReplayRequest{EventIDs: []int64{id}, Limit: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := worker.DeliverOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if metrics.replay["metric-worker/requeued"] != 1 {
		t.Fatalf("replay metrics = %+v", metrics.replay)
	}

	poison := &workerRecorder{fn: func(context.Context, *types.OutboxEvent) error { return audit.Permanent(errors.New("poison")) }}
	deadWorker := newWorker(t, database, []audit.NamedHandler{poison.handler("metric-dead-worker", types.EventTeamCreated)}, audit.WithWorkerMetrics(metrics))
	appendWorkerEvent(t, ctx, database, types.EventTeamCreated, map[string]string{"event": "dead"})
	if _, err := deadWorker.DeliverOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if metrics.outcomes["metric-dead-worker/dead_letter"] != 1 || metrics.backlogs["metric-dead-worker"].DeadLetters != 1 {
		t.Fatalf("dead-letter metrics = %+v backlog=%+v", metrics.outcomes, metrics.backlogs["metric-dead-worker"])
	}
	result, err := worker.Prune(ctx, audit.RetentionPolicy{Before: time.Now().Add(time.Hour), Batch: 10})
	if err != nil || result.Deleted != 2 || metrics.retention["deleted"] != 2 {
		t.Fatalf("retention result = %+v err=%v metrics=%+v", result, err, metrics.retention)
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
	if result.Deleted != 2 || result.SkippedActive != 0 {
		t.Fatalf("retention result = %+v, want two deletions and no selected active rows", result)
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

func TestReplayAllScansPastUnmatchedBatch(t *testing.T) {
	ctx := context.Background()
	database := workerDB(t)
	recorder := &workerRecorder{}
	worker := newWorker(t, database, []audit.NamedHandler{recorder.handler("filtered-replay-worker", types.EventTenantCreated)})
	appendWorkerEvent(t, ctx, database, types.EventTeamCreated, map[string]string{"event": "unmatched-1"})
	appendWorkerEvent(t, ctx, database, types.EventTeamCreated, map[string]string{"event": "unmatched-2"})
	target := appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"event": "target"})
	if n, err := worker.DeliverOnce(ctx); err != nil || n != 1 {
		t.Fatalf("initial delivery n=%d err=%v", n, err)
	}
	result, err := worker.ReplayAll(ctx, nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	if result.Selected != 1 || result.Requeued != 1 {
		t.Fatalf("ReplayAll stopped before matching event %d: %+v", target, result)
	}
	if n, err := worker.DeliverOnce(ctx); err != nil || n != 1 || recorder.count() != 2 {
		t.Fatalf("replayed delivery n=%d calls=%d err=%v, want 1/2", n, recorder.count(), err)
	}
}

func TestRetentionScansPastNonterminalPrefix(t *testing.T) {
	ctx := context.Background()
	database := workerDB(t)
	active := appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"state": "active"})
	terminal := appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"state": "terminal"})
	recorder := &workerRecorder{}
	worker := newWorker(t, database, []audit.NamedHandler{recorder.handler("paged-retention-worker", types.EventTenantCreated)})
	if _, err := database.Pool.Exec(ctx, `UPDATE outbox_deliveries
		SET status='retry',next_attempt_at=now()+interval '1 day' WHERE outbox_event_id=$1`, active); err != nil {
		t.Fatal(err)
	}
	if n, err := worker.DeliverOnce(ctx); err != nil || n != 1 {
		t.Fatalf("terminal setup delivery n=%d err=%v", n, err)
	}
	result, err := worker.Prune(ctx, audit.RetentionPolicy{Before: time.Now().Add(time.Hour), Batch: 1})
	if err != nil {
		t.Fatal(err)
	}
	if result.Deleted != 1 || result.SkippedActive != 0 {
		t.Fatalf("retention did not scan past the nonterminal prefix: %+v", result)
	}
	var activeExists, terminalExists bool
	if err := database.Pool.QueryRow(ctx, `SELECT
		EXISTS(SELECT 1 FROM outbox WHERE id=$1),EXISTS(SELECT 1 FROM outbox WHERE id=$2)`, active, terminal).
		Scan(&activeExists, &terminalExists); err != nil {
		t.Fatal(err)
	}
	if !activeExists || terminalExists {
		t.Fatalf("retention rows: active exists=%t terminal exists=%t; want true/false", activeExists, terminalExists)
	}
}

func TestReplayFailureDoesNotPublishRolledBackResults(t *testing.T) {
	ctx := context.Background()
	database := workerDB(t)
	first := &workerRecorder{}
	second := &workerRecorder{}
	metrics := newRecordingMetrics()
	worker := newWorker(t, database, []audit.NamedHandler{
		first.handler("replay-first", types.EventTenantCreated),
		second.handler("replay-second", types.EventTenantCreated),
	}, audit.WithWorkerMetrics(metrics))
	id := appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"event": "atomic"})
	if n, err := worker.DeliverOnce(ctx); err != nil || n != 2 {
		t.Fatalf("initial delivery n=%d err=%v", n, err)
	}
	if _, err := database.Pool.Exec(ctx, `CREATE FUNCTION fail_second_replay() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.handler_name='replay-second' THEN RAISE EXCEPTION 'forced second-handler failure'; END IF;
			RETURN NEW;
		END $$;
		CREATE TRIGGER fail_second_replay BEFORE UPDATE ON outbox_deliveries
		FOR EACH ROW EXECUTE FUNCTION fail_second_replay()`); err != nil {
		t.Fatal(err)
	}
	result, err := worker.Replay(ctx, audit.ReplayRequest{EventIDs: []int64{id}, Limit: 1})
	if err == nil {
		t.Fatal("second-handler failure was not returned")
	}
	if result.Selected != 0 || result.Requeued != 0 || result.ActiveSkipped != 0 || result.Failed != 1 {
		t.Fatalf("rolled-back replay result = %+v, want only Failed=1", result)
	}
	if len(metrics.replay) != 1 || metrics.replay["replay-second/failed"] != 1 {
		t.Fatalf("rolled-back replay metrics = %+v, want only replay-second/failed=1", metrics.replay)
	}
	var nonterminal, attempts int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status<>'delivered'),
		COALESCE(sum(attempts),0) FROM outbox_deliveries WHERE outbox_event_id=$1`, id).
		Scan(&nonterminal, &attempts); err != nil {
		t.Fatal(err)
	}
	if nonterminal != 0 || attempts != 2 {
		t.Fatalf("rollback changed delivery state: nonterminal=%d total attempts=%d, want 0/2", nonterminal, attempts)
	}
}
