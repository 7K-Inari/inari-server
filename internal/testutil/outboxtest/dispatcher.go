//go:build integration

// Package outboxtest drives the real PostgreSQL worker synchronously in module tests.
package outboxtest

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/db"
)

// Dispatcher builds a PostgreSQL outbox worker.
func Dispatcher(t *testing.T, database *db.DB, interval time.Duration, handlers ...audit.NamedHandler) *audit.Worker {
	t.Helper()
	return DispatcherWithOptions(t, database, interval, handlers)
}

// DispatcherWithOptions builds a PostgreSQL worker with bounded test options.
func DispatcherWithOptions(t *testing.T, database *db.DB, interval time.Duration, handlers []audit.NamedHandler, opts ...audit.WorkerOption) *audit.Worker {
	t.Helper()
	d, err := audit.NewWorker(context.Background(), database, interval, handlers, opts...)
	if err != nil {
		t.Fatalf("new worker: %v", err)
	}
	return d
}

// DispatchOnce synchronously provisions and drains one bounded worker batch per handler.
func DispatchOnce(ctx context.Context, d *audit.Worker) error {
	_, err := d.DeliverOnce(ctx)
	return err
}

// CrashBeforeOutcome performs the handler side effect on a real claimed row,
// then abandons and expires the claim without recording an outcome. A fresh
// worker can then prove the module's redelivery/idempotency contract.
func CrashBeforeOutcome(ctx context.Context, database *db.DB, handler audit.NamedHandler) (audit.Claim, error) {
	store := audit.NewDeliveryStore(database)
	if _, err := store.Provision(ctx, handler.Name(), handler.EventTypes(), 1); err != nil {
		return audit.Claim{}, err
	}
	claims, err := store.Claim(ctx, handler.Name(), "crash-fixture", 1, time.Minute)
	if err != nil {
		return audit.Claim{}, err
	}
	if len(claims) != 1 {
		return audit.Claim{}, fmt.Errorf("crash fixture claims = %d, want 1", len(claims))
	}
	claim := claims[0]
	if err := handler.Handle(ctx, &claim.Event); err != nil {
		return claim, err
	}
	_, err = database.Pool.Exec(ctx, `UPDATE outbox_deliveries
		SET lease_expires_at=now()-interval '1 second'
		WHERE outbox_event_id=$1 AND handler_name=$2 AND claim_token=$3::uuid`, claim.Event.ID, claim.HandlerName, claim.Token)
	return claim, err
}
