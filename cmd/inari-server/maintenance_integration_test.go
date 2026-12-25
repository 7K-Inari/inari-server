//go:build integration

package main

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/7K-Inari/inari-server/internal/types"
)

func TestMain(m *testing.M) {
	if os.Getenv(eventRecoveryHelperModeEnv) == eventRecoveryHelperMode {
		os.Exit(m.Run())
	}
	// The recovery proof uses logical decoding; other packages retain the
	// shared harness's default WAL configuration.
	_ = os.Setenv("INARI_TEST_POSTGRES_WAL_LEVEL", "logical")
	ctx := context.Background()
	_, _ = testutil.SharedPostgres(ctx)
	code := m.Run()
	_ = testutil.TerminateShared(ctx)
	os.Exit(code)
}

func TestTerminalTenantApprovalHistoryEventuallyPrunes(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	insert := func(age time.Duration) int64 {
		var id int64
		if err := database.Pool.QueryRow(ctx, `INSERT INTO outbox(org_id,event_type,payload,occurred_at)
			VALUES('org:worker',$1,'{"approvalId":"approval-1"}',now()-($2*interval '1 second')) RETURNING id`,
			types.EventApprovalDecided, age.Seconds()).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	oldTerminal := insert(2 * time.Hour)
	newTerminal := insert(0)
	oldPending := insert(2 * time.Hour)

	worker, err := audit.NewWorker(ctx, database, time.Hour, buildOutboxHandlers(outboxHandlerDeps{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{oldTerminal, newTerminal} {
		if _, err := database.Pool.Exec(ctx, `UPDATE outbox_deliveries SET status='delivered',completed_at=now(),next_attempt_at=now()
			WHERE outbox_event_id=$1`, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := pruneOutboxHistory(ctx, worker, time.Hour, 500, 4); err != nil {
		t.Fatal(err)
	}
	assertPresent := func(id int64, want bool) {
		var present bool
		if err := database.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM outbox WHERE id=$1)`, id).Scan(&present); err != nil {
			t.Fatal(err)
		}
		if present != want {
			t.Errorf("outbox event %d present=%t, want %t", id, present, want)
		}
	}
	assertPresent(oldTerminal, false)
	assertPresent(newTerminal, true)
	assertPresent(oldPending, true)
}
