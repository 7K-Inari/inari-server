//go:build integration

package audit_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/7K-Inari/inari-server/internal/types"
)

func workerDB(t *testing.T) *db.DB {
	t.Helper()
	pg, err := testutil.SharedPostgres(context.Background())
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	return database
}

type workerRecorder struct {
	mu     sync.Mutex
	calls  int
	events []types.OutboxEvent
	fn     func(context.Context, *types.OutboxEvent) error
}

func (r *workerRecorder) handler(name string, eventTypes ...string) audit.NamedHandler {
	return audit.Named(name, audit.HandlerFunc{Types: eventTypes, Fn: func(ctx context.Context, event *types.OutboxEvent) error {
		r.mu.Lock()
		r.calls++
		r.events = append(r.events, *event)
		fn := r.fn
		r.mu.Unlock()
		if fn != nil {
			return fn(ctx, event)
		}
		return nil
	}})
}

func (r *workerRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func appendWorkerEvent(t *testing.T, ctx context.Context, database *db.DB, eventType string, payload any) int64 {
	t.Helper()
	if err := database.WithTx(ctx, func(tx pgx.Tx) error {
		return audit.AppendOutbox(ctx, tx, "org:worker", eventType, payload)
	}); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := database.Pool.QueryRow(ctx, `SELECT max(id) FROM outbox`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func newWorker(t *testing.T, database *db.DB, handlers []audit.NamedHandler, opts ...audit.WorkerOption) *audit.Worker {
	t.Helper()
	worker, err := audit.NewWorker(context.Background(), database, time.Hour, handlers, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return worker
}

func TestWorkerDeliversStableEventAndFiltersHandlers(t *testing.T) {
	ctx := context.Background()
	database := workerDB(t)
	tenants := &workerRecorder{}
	teams := &workerRecorder{}
	worker := newWorker(t, database, []audit.NamedHandler{
		tenants.handler("tenant-worker", types.EventTenantCreated),
		teams.handler("team-worker", types.EventTeamCreated),
	})
	tenantID := appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"slug": "acme"})
	appendWorkerEvent(t, ctx, database, types.EventTeamCreated, map[string]string{"team": "platform"})

	n, err := worker.DeliverOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 || tenants.count() != 1 || teams.count() != 1 {
		t.Fatalf("deliveries = %d, tenants = %d, teams = %d; want 2/1/1", n, tenants.count(), teams.count())
	}
	event := tenants.events[0]
	if event.ID != tenantID || event.OrgID != "org:worker" || event.EventType != types.EventTenantCreated || event.OccurredAt.IsZero() {
		t.Fatalf("unstable envelope: %+v", event)
	}
	var delivered int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox_deliveries WHERE status='delivered'`).Scan(&delivered); err != nil {
		t.Fatal(err)
	}
	if delivered != 2 {
		t.Fatalf("delivered rows = %d, want 2", delivered)
	}
}

func TestWorkerTransientOutageNeverDeadLetters(t *testing.T) {
	ctx := context.Background()
	database := workerDB(t)
	recorder := &workerRecorder{}
	recorder.fn = func(context.Context, *types.OutboxEvent) error {
		if recorder.count() <= 51 {
			return errors.New("dependency unavailable")
		}
		return nil
	}
	worker := newWorker(t, database, []audit.NamedHandler{recorder.handler("outage-worker", types.EventTenantCreated)}, audit.WithJitterSource(func() float64 { return 0 }))
	appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"slug": "acme"})
	for i := 0; i < 51; i++ {
		if _, err := worker.DeliverOnce(ctx); err != nil {
			t.Fatal(err)
		}
	}
	var status string
	var attempts int
	if err := database.Pool.QueryRow(ctx, `SELECT status,attempts FROM outbox_deliveries WHERE handler_name='outage-worker'`).Scan(&status, &attempts); err != nil {
		t.Fatal(err)
	}
	if status != "retry" || attempts != 51 {
		t.Fatalf("after outage: status=%s attempts=%d, want retry/51", status, attempts)
	}
	if _, err := worker.DeliverOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if err := database.Pool.QueryRow(ctx, `SELECT status FROM outbox_deliveries WHERE handler_name='outage-worker'`).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "delivered" || recorder.count() != 52 {
		t.Fatalf("after recovery: status=%s calls=%d, want delivered/52", status, recorder.count())
	}
}

func TestWorkerPermanentFailureIsPerHandler(t *testing.T) {
	ctx := context.Background()
	database := workerDB(t)
	poison := &workerRecorder{fn: func(context.Context, *types.OutboxEvent) error { return audit.Permanent(errors.New("poison")) }}
	healthy := &workerRecorder{}
	worker := newWorker(t, database, []audit.NamedHandler{
		poison.handler("poison-worker", types.EventTenantCreated),
		healthy.handler("healthy-worker", types.EventTenantCreated),
	})
	appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"slug": "acme"})
	if _, err := worker.DeliverOnce(ctx); err != nil {
		t.Fatal(err)
	}
	states := map[string]string{}
	rows, err := database.Pool.Query(ctx, `SELECT handler_name,status FROM outbox_deliveries ORDER BY handler_name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var name, status string
		if err := rows.Scan(&name, &status); err != nil {
			t.Fatal(err)
		}
		states[name] = status
	}
	if states["poison-worker"] != "dead_letter" || states["healthy-worker"] != "delivered" || healthy.count() != 1 {
		t.Fatalf("handler states = %v, healthy calls = %d", states, healthy.count())
	}
	if n, err := worker.DeliverOnce(ctx); err != nil || n != 0 || poison.count() != 1 {
		t.Fatalf("dead letter was redelivered: n=%d err=%v calls=%d", n, err, poison.count())
	}
}

func TestWorkerHandlerIORunsOutsideClaimTransaction(t *testing.T) {
	ctx := context.Background()
	database := workerDB(t)
	started := make(chan struct{})
	release := make(chan struct{})
	recorder := &workerRecorder{fn: func(context.Context, *types.OutboxEvent) error {
		close(started)
		<-release
		return nil
	}}
	worker := newWorker(t, database, []audit.NamedHandler{recorder.handler("locking-worker", types.EventTenantCreated)})
	id := appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"slug": "acme"})
	done := make(chan error, 1)
	go func() {
		_, err := worker.DeliverOnce(ctx)
		done <- err
	}()
	<-started
	connection, err := database.Pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var lockedID int64
	lockErr := connection.QueryRow(ctx, `SELECT id FROM outbox WHERE id=$1 FOR UPDATE NOWAIT`, id).Scan(&lockedID)
	connection.Release()
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if lockErr != nil {
		t.Fatalf("outbox row remained locked during handler I/O: %v", lockErr)
	}
}

func TestDeliveryStoreRejectsStaleOutcome(t *testing.T) {
	ctx := context.Background()
	database := workerDB(t)
	id := appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"slug": "acme"})
	store := audit.NewDeliveryStore(database)
	if _, err := store.Provision(ctx, "lease-worker", []string{types.EventTenantCreated}, 10); err != nil {
		t.Fatal(err)
	}
	oldClaims, err := store.Claim(ctx, "lease-worker", "old", 1, time.Minute)
	if err != nil || len(oldClaims) != 1 {
		t.Fatalf("old claim = %v, %v", oldClaims, err)
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE outbox_deliveries SET lease_expires_at=now()-interval '1 second' WHERE outbox_event_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	newClaims, err := store.Claim(ctx, "lease-worker", "new", 1, time.Minute)
	if err != nil || len(newClaims) != 1 {
		t.Fatalf("new claim = %v, %v", newClaims, err)
	}
	if oldClaims[0].Token == newClaims[0].Token {
		t.Fatal("replacement claim reused token")
	}
	applied, err := store.Complete(ctx, oldClaims[0], audit.OutcomeDelivered, "", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if applied {
		t.Fatal("stale outcome completed replacement claim")
	}
	applied, err = store.Complete(ctx, newClaims[0], audit.OutcomeDelivered, "", time.Time{})
	if err != nil || !applied {
		t.Fatalf("current outcome applied=%t err=%v", applied, err)
	}
}

func TestWorkerDoesNotSkipLowerIDLateCommit(t *testing.T) {
	ctx := context.Background()
	database := workerDB(t)
	recorder := &workerRecorder{}
	worker := newWorker(t, database, []audit.NamedHandler{recorder.handler("commit-worker", types.EventTenantCreated)})
	tx1, err := database.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var lower int64
	if err := tx1.QueryRow(ctx, `INSERT INTO outbox(org_id,event_type,payload) VALUES('org:worker',$1,'{}') RETURNING id`, types.EventTenantCreated).Scan(&lower); err != nil {
		t.Fatal(err)
	}
	higher := appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"commit": "higher"})
	if higher <= lower {
		t.Fatalf("IDs not ordered for fixture: lower=%d higher=%d", lower, higher)
	}
	if _, err := worker.DeliverOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if recorder.count() != 1 || recorder.events[0].ID != higher {
		t.Fatalf("first poll events = %+v, want only higher ID %d", recorder.events, higher)
	}
	if err := tx1.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := worker.DeliverOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if recorder.count() != 2 || recorder.events[1].ID != lower {
		t.Fatalf("second poll events = %+v, want lower ID %d", recorder.events, lower)
	}
}

func TestWorkerBackfillsBeforeConstruction(t *testing.T) {
	ctx := context.Background()
	database := workerDB(t)
	id := appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"slug": "acme"})
	recorder := &workerRecorder{}
	worker := newWorker(t, database, []audit.NamedHandler{recorder.handler("late-worker", types.EventTenantCreated)})
	if n, err := worker.DeliverOnce(ctx); err != nil || n != 1 || recorder.count() != 1 || recorder.events[0].ID != id {
		t.Fatalf("late worker n=%d err=%v events=%+v", n, err, recorder.events)
	}
}

func TestWorkerCrashBeforeOutcomeRedeliversAfterExpiry(t *testing.T) {
	ctx := context.Background()
	database := workerDB(t)
	recorder := &workerRecorder{}
	crash := errors.New("simulated process loss")
	worker := newWorker(t, database, []audit.NamedHandler{recorder.handler("crash-worker", types.EventTenantCreated)}, audit.WithBeforeOutcome(func(audit.Claim) error { return crash }))
	id := appendWorkerEvent(t, ctx, database, types.EventTenantCreated, map[string]string{"slug": "acme"})
	if _, err := worker.DeliverOnce(ctx); !errors.Is(err, crash) {
		t.Fatalf("crash error = %v", err)
	}
	if recorder.count() != 1 {
		t.Fatalf("side-effect calls = %d, want 1", recorder.count())
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE outbox_deliveries SET lease_expires_at=now()-interval '1 second' WHERE outbox_event_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	metrics := newRecordingMetrics()
	survivor := newWorker(t, database, []audit.NamedHandler{recorder.handler("crash-worker", types.EventTenantCreated)}, audit.WithWorkerMetrics(metrics))
	if _, err := survivor.DeliverOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if recorder.count() != 2 || recorder.events[0].ID != recorder.events[1].ID {
		t.Fatalf("redelivery events = %+v", recorder.events)
	}
	var status string
	if err := database.Pool.QueryRow(ctx, `SELECT status FROM outbox_deliveries WHERE outbox_event_id=$1`, id).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "delivered" {
		t.Fatalf("status = %s, want delivered", status)
	}
	if metrics.retries["crash-worker/claim_expired"] != 1 {
		t.Fatalf("claim-expiry metrics = %+v", metrics.retries)
	}
}

func TestWorkerMalformedJSONDeadLetters(t *testing.T) {
	ctx := context.Background()
	database := workerDB(t)
	recorder := &workerRecorder{fn: func(_ context.Context, event *types.OutboxEvent) error {
		var payload map[string]any
		if err := json.Unmarshal(event.Payload, &payload); err != nil {
			return fmt.Errorf("decode: %w", err)
		}
		return nil
	}}
	worker := newWorker(t, database, []audit.NamedHandler{recorder.handler("json-worker", types.EventTenantCreated)})
	if err := database.Pool.QueryRow(ctx, `INSERT INTO outbox(org_id,event_type,payload) VALUES('org:worker',$1,'[]') RETURNING id`, types.EventTenantCreated).Scan(new(int64)); err != nil {
		t.Fatal(err)
	}
	if _, err := worker.DeliverOnce(ctx); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := database.Pool.QueryRow(ctx, `SELECT status FROM outbox_deliveries WHERE handler_name='json-worker'`).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "dead_letter" {
		t.Fatalf("status = %s, want dead_letter", status)
	}
}
