//go:build integration

package audit_test

import (
	"context"
	"testing"
	"time"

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
