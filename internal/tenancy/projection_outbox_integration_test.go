//go:build integration

package tenancy_test

import (
	"context"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/testutil/outboxtest"
	"github.com/7K-Inari/inari-server/internal/types"
)

// deliverTenancyProjectionOutbox completes the ModelV2 delivery gate used by team
// lifecycle tests. Projection behavior itself is covered in internal/iam; this
// fixture verifies only the durable-delivery precondition for reactivation.
func deliverTenancyProjectionOutbox(t *testing.T, database *db.DB) {
	t.Helper()
	handler := audit.HandlerFunc{Types: []string{types.EventTeamCreated, types.EventTeamDeleted}, Fn: func(context.Context, *types.OutboxEvent) error {
		return nil
	}}
	dispatcher := outboxtest.Dispatcher(t, database, 10*time.Millisecond, audit.Named("iam-reprojection", handler))
	if err := outboxtest.DispatchOnce(context.Background(), dispatcher); err != nil {
		t.Fatal(err)
	}
}
