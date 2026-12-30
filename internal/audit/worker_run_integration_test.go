//go:build integration

package audit_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/types"
)

func waitWorkerCalls(t *testing.T, recorder *workerRecorder, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if recorder.count() >= want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("handler calls = %d, want at least %d", recorder.count(), want)
}

func TestWorkerRunUsesPollingWithoutListener(t *testing.T) {
	ctx := context.Background()
	database := workerDB(t)
	recorder := &workerRecorder{}
	worker := newWorker(t, database, []audit.NamedHandler{recorder.handler("poll-run-worker", types.EventTenantCreated)}, audit.WithWorkerListener(false), audit.WithWorkerPollInterval(20*time.Millisecond))
	appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"mode": "poll"})
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		worker.Run(runCtx)
		close(done)
	}()
	waitWorkerCalls(t, recorder, 1)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not stop")
	}
}

func TestWorkerRunWakesOnNotification(t *testing.T) {
	ctx := context.Background()
	database := workerDB(t)
	recorder := &workerRecorder{}
	worker := newWorker(t, database, []audit.NamedHandler{recorder.handler("notify-run-worker", types.EventTenantCreated)})
	appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"mode": "notify"})
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		worker.Run(runCtx)
		close(done)
	}()
	waitWorkerCalls(t, recorder, 1)
	cancel()
	<-done
}

func TestWorkerListenerReconnectsAfterTermination(t *testing.T) {
	ctx := context.Background()
	database := workerDB(t)
	recorder := &workerRecorder{}
	worker := newWorker(t, database, []audit.NamedHandler{recorder.handler("reconnect-worker", types.EventTenantCreated)})
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		worker.Run(runCtx)
		close(done)
	}()
	appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"event": "before"})
	waitWorkerCalls(t, recorder, 1)
	var listenerPID int
	deadline := time.Now().Add(5 * time.Second)
	for {
		err := database.Pool.QueryRow(ctx, `SELECT pid FROM pg_stat_activity
			WHERE query='LISTEN inari_outbox_events' AND pid<>pg_backend_pid() LIMIT 1`).Scan(&listenerPID)
		if err == nil {
			break
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatal("LISTEN connection was not established")
		}
		time.Sleep(10 * time.Millisecond)
	}
	var terminated bool
	if err := database.Pool.QueryRow(ctx, `SELECT pg_terminate_backend($1)`, listenerPID).Scan(&terminated); err != nil {
		t.Fatal(err)
	}
	if !terminated {
		t.Fatal("listener backend was not terminated")
	}
	appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"event": "after"})
	waitWorkerCalls(t, recorder, 2)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not stop after listener reconnect")
	}
}

func TestWorkerRenewsLongHandlerClaim(t *testing.T) {
	ctx := context.Background()
	database := workerDB(t)
	started := make(chan struct{})
	release := make(chan struct{})
	recorder := &workerRecorder{fn: func(context.Context, *types.OutboxEvent) error {
		close(started)
		<-release
		return nil
	}}
	worker := newWorker(t, database, []audit.NamedHandler{recorder.handler("renew-run-worker", types.EventTenantCreated)}, audit.WithWorkerLease(120*time.Millisecond))
	id := appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"mode": "renew"})
	done := make(chan error, 1)
	go func() {
		_, err := worker.DeliverOnce(ctx)
		done <- err
	}()
	<-started
	time.Sleep(350 * time.Millisecond)
	competitor := newWorker(t, database, []audit.NamedHandler{recorder.handler("renew-run-worker", types.EventTenantCreated)})
	if n, err := competitor.DeliverOnce(ctx); err != nil || n != 0 {
		t.Fatalf("competitor claimed renewed delivery: n=%d err=%v", n, err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var attempts int
	if err := database.Pool.QueryRow(ctx, `SELECT attempts FROM outbox_deliveries WHERE outbox_event_id=$1`, id).Scan(&attempts); err != nil {
		t.Fatal(err)
	}
	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1", attempts)
	}
}

func TestWorkerRenewsAllOutstandingBatchClaims(t *testing.T) {
	ctx := context.Background()
	database := workerDB(t)
	recorder := &workerRecorder{}
	recorder.fn = func(context.Context, *types.OutboxEvent) error {
		if recorder.count() == 1 {
			time.Sleep(350 * time.Millisecond)
		}
		return nil
	}
	worker := newWorker(t, database, []audit.NamedHandler{recorder.handler("batch-renewal-worker", types.EventTenantCreated)},
		audit.WithWorkerBatch(2), audit.WithWorkerLease(120*time.Millisecond), audit.WithWorkerListener(false))
	first := appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"event": "first"})
	second := appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"event": "second"})
	if n, err := worker.DeliverOnce(ctx); err != nil || n != 2 {
		t.Fatalf("batch delivery n=%d err=%v, want two delivered claims", n, err)
	}
	rows, err := database.Pool.Query(ctx, `SELECT outbox_event_id,status,attempts FROM outbox_deliveries
		WHERE outbox_event_id=ANY($1::bigint[]) ORDER BY outbox_event_id`, []int64{first, second})
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var status string
		var attempts int
		if err := rows.Scan(&id, &status, &attempts); err != nil {
			t.Fatal(err)
		}
		if status != "delivered" || attempts != 1 {
			t.Errorf("claim %d has status=%s attempts=%d, want delivered/1", id, status, attempts)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

func TestWorkerRenewsBatchAcrossFastHandlers(t *testing.T) {
	const (
		lease        = 900 * time.Millisecond
		handlerDelay = 100 * time.Millisecond
		batch        = 10
	)
	if handlerDelay >= lease/3 || batch*handlerDelay <= lease {
		t.Fatal("fixture must finish every handler before lease/3 while exceeding the lease cumulatively")
	}
	ctx := context.Background()
	database := workerDB(t)
	recorder := &workerRecorder{fn: func(context.Context, *types.OutboxEvent) error {
		time.Sleep(handlerDelay)
		return nil
	}}
	worker := newWorker(t, database, []audit.NamedHandler{recorder.handler("fast-batch-renewal-worker", types.EventTenantCreated)},
		audit.WithWorkerBatch(batch), audit.WithWorkerLease(lease), audit.WithWorkerListener(false))
	ids := make([]int64, 0, batch)
	for i := 0; i < batch; i++ {
		ids = append(ids, appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]int{"event": i}))
	}
	if n, err := worker.DeliverOnce(ctx); err != nil || n != batch {
		t.Fatalf("fast batch delivery n=%d err=%v, want %d", n, err, batch)
	}
	secondN, err := worker.DeliverOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var deliveredOnce, attempts int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status='delivered' AND attempts=1),COALESCE(sum(attempts),0)
		FROM outbox_deliveries WHERE outbox_event_id=ANY($1::bigint[])`, ids).Scan(&deliveredOnce, &attempts); err != nil {
		t.Fatal(err)
	}
	if secondN != 0 || deliveredOnce != batch || attempts != batch || recorder.count() != batch {
		t.Fatalf("second pass n=%d delivered-once=%d/%d attempts=%d calls=%d; want 0/%d/%d/%d",
			secondN, deliveredOnce, batch, attempts, recorder.count(), batch, batch, batch)
	}
}

func TestWorkerRenewalLossCancelsWithoutOutcome(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	database := workerDB(t)
	started := make(chan struct{})
	canceled := make(chan struct{})
	recorder := &workerRecorder{fn: func(ctx context.Context, _ *types.OutboxEvent) error {
		close(started)
		<-ctx.Done()
		close(canceled)
		return ctx.Err()
	}}
	worker := newWorker(t, database, []audit.NamedHandler{recorder.handler("renewal-loss-worker", types.EventTenantCreated)},
		audit.WithWorkerBatch(2), audit.WithWorkerLease(240*time.Millisecond), audit.WithWorkerListener(false))
	first := appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"event": "first"})
	second := appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"event": "second"})
	done := make(chan error, 1)
	go func() {
		_, err := worker.DeliverOnce(ctx)
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("first handler did not start")
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE outbox_deliveries SET lease_expires_at=now()-interval '1 second'
		WHERE outbox_event_id=$1 AND handler_name='renewal-loss-worker'`, second); err != nil {
		t.Fatal(err)
	}
	replacement, err := audit.NewDeliveryStore(database).Claim(ctx, "renewal-loss-worker", "competitor", 1, time.Minute)
	if err != nil || len(replacement) != 1 || replacement[0].Event.ID != second || replacement[0].Attempts != 2 || !replacement[0].Recovered {
		t.Fatalf("replacement claim = %+v, err=%v; want recovered second attempt", replacement, err)
	}
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "no longer owned") {
			t.Fatalf("delivery error = %v, want outstanding ownership loss", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("renewal loss did not stop delivery")
	}
	select {
	case <-canceled:
	default:
		t.Fatal("renewal loss returned without cancelling the active handler")
	}
	if recorder.count() != 1 {
		t.Fatalf("handler calls = %d, want only the blocked first handler", recorder.count())
	}
	for _, tc := range []struct {
		id          int64
		wantStatus  string
		wantAttempt int
	}{
		{id: first, wantStatus: "claimed", wantAttempt: 1},
		{id: second, wantStatus: "claimed", wantAttempt: 2},
	} {
		var status, claimToken string
		var attempts int
		var completedAt *time.Time
		if err := database.Pool.QueryRow(ctx, `SELECT status,attempts,claim_token,completed_at FROM outbox_deliveries
			WHERE outbox_event_id=$1 AND handler_name='renewal-loss-worker'`, tc.id).Scan(&status, &attempts, &claimToken, &completedAt); err != nil {
			t.Fatal(err)
		}
		if status != tc.wantStatus || attempts != tc.wantAttempt || claimToken == "" || completedAt != nil {
			t.Errorf("event %d outcome = status=%s attempts=%d token=%q completed_at=%v; want unfinished claim %s/%d",
				tc.id, status, attempts, claimToken, completedAt, tc.wantStatus, tc.wantAttempt)
		}
	}
}

func TestWorkerRunCancellationReleasesClaim(t *testing.T) {
	ctx := context.Background()
	database := workerDB(t)
	started := make(chan struct{})
	recorder := &workerRecorder{fn: func(ctx context.Context, _ *types.OutboxEvent) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	}}
	worker := newWorker(t, database, []audit.NamedHandler{recorder.handler("shutdown-worker", types.EventTenantCreated)}, audit.WithWorkerListener(false))
	appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"mode": "shutdown"})
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		worker.Run(runCtx)
		close(done)
	}()
	<-started
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not stop after handler cancellation")
	}
	var status string
	if err := database.Pool.QueryRow(ctx, `SELECT status FROM outbox_deliveries WHERE handler_name='shutdown-worker'`).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "retry" {
		t.Fatalf("status = %s, want retry", status)
	}
}
