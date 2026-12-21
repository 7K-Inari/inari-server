//go:build integration

package eventbustest

import (
	"context"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/db"
)

// Dispatcher builds a PostgreSQL outbox dispatcher. The legacy package/name is
// retained only to keep module integration tests source-compatible until W4.
func Dispatcher(t *testing.T, database *db.DB, interval time.Duration, handlers ...audit.NamedHandler) *audit.Dispatcher {
	t.Helper()
	d, err := audit.NewDispatcher(context.Background(), database, nil, interval, handlers)
	if err != nil {
		t.Fatalf("new dispatcher: %v", err)
	}
	return d
}

// DispatchOnce synchronously provisions and drains one bounded worker batch per handler.
func DispatchOnce(ctx context.Context, d *audit.Dispatcher) error {
	_, err := d.DeliverOnce(ctx)
	return err
}
