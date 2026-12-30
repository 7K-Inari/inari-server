//go:build integration

// Run retention (M8.W6): terminal runs older than INARI_SCAFFOLD_RUN_TTL
// are reaped at the end of each reconcile tick; non-terminal and fresh
// terminal runs are kept.
package scaffold

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/catalog"
	"github.com/7K-Inari/inari-server/internal/types"
)

func TestRunRetentionReaper(t *testing.T) {
	f := newITFixture(t)
	ctx := context.Background()
	auditStore := audit.NewStore()
	catSvc := catalog.NewService(f.db, catalog.NewStore(), nil, auditStore, nil)
	svc := NewService(f.db, NewStore(), auditStore, catSvc, Config{MaxAttempts: 5, GitOrg: "acme-platform", RunTTL: time.Hour}, slog.Default())

	mkRun := func(name string) string {
		// Distinct values per run — identical submits dedup on the
		// idempotency key.
		run, _, _, err := svc.CreateRun(ctx, "dev-1", "org:acme", "template:go-service", "", "",
			json.RawMessage(`{"name":"`+name+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		return run.ID
	}
	setPhase := func(id, phase string, age time.Duration) {
		if _, err := f.db.Pool.Exec(ctx,
			`UPDATE scaffold_runs SET phase=$2, updated_at=now()-$3::interval WHERE id=$1`,
			id, phase, age.String()); err != nil {
			t.Fatal(err)
		}
	}
	oldCompleted := mkRun("old-completed")     // terminal, past TTL → reaped
	freshCompleted := mkRun("fresh-completed") // terminal, fresh → kept
	oldFailed := mkRun("old-failed")           // terminal, past TTL → reaped
	oldPending := mkRun("old-pending")         // non-terminal, past TTL → kept
	setPhase(oldCompleted, "completed", 2*time.Hour)
	setPhase(freshCompleted, "completed", time.Minute)
	setPhase(oldFailed, "failed", 48*time.Hour)
	setPhase(oldPending, "pending", 48*time.Hour)

	svc.reconcileOnce(ctx, time.Minute)

	exists := func(id string) bool {
		var n int
		if err := f.db.Pool.QueryRow(ctx, `SELECT count(*) FROM scaffold_runs WHERE id=$1`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}
	if exists(oldCompleted) {
		t.Error("old completed run not reaped")
	}
	if exists(oldFailed) {
		t.Error("old failed run not reaped")
	}
	if !exists(freshCompleted) {
		t.Error("fresh completed run reaped")
	}
	if !exists(oldPending) {
		t.Error("non-terminal run reaped")
	}
	// Steps cascade with the run row.
	var stepRows int
	if err := f.db.Pool.QueryRow(ctx,
		`SELECT count(*) FROM scaffold_run_steps WHERE run_id = $1`, oldCompleted).Scan(&stepRows); err != nil {
		t.Fatal(err)
	}
	if stepRows != 0 {
		t.Errorf("orphaned steps after reap: %d", stepRows)
	}
	// TTL disabled → nothing reaped.
	svcNoTTL := NewService(f.db, NewStore(), auditStore, catSvc, Config{MaxAttempts: 5, GitOrg: "acme-platform"}, slog.Default())
	svcNoTTL.reconcileOnce(ctx, time.Minute)
	if !exists(freshCompleted) {
		t.Error("reaper ran with TTL disabled")
	}

	var reaped int
	if err := f.db.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE event_type=$1 AND payload->>'runId' IN ($2,$3)`,
		types.EventScaffoldRunReaped, oldCompleted, oldFailed).Scan(&reaped); err != nil || reaped != 2 {
		t.Fatalf("terminal reaped events = %d, %v; want 2", reaped, err)
	}
	if err := f.db.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE event_type=$1 AND payload->>'runId' IN ($2,$3)`,
		types.EventScaffoldRunReaped, freshCompleted, oldPending).Scan(&reaped); err != nil || reaped != 0 {
		t.Fatalf("retained run reaped events = %d, %v; want 0", reaped, err)
	}
}

func TestRunRetentionReaperBatchBoundOrderAndEvents(t *testing.T) {
	svc := newReaperEventService(t)
	ctx := context.Background()
	prefix := "run:batch-"
	seedReaperRuns(t, svc, prefix, 120)
	svc.reapExpired(ctx)
	if remaining := reaperRunCount(t, svc, prefix); remaining != 20 {
		t.Fatalf("first batch remaining = %d, want 20", remaining)
	}
	events := reaperEvents(t, svc, prefix)
	if len(events) != 100 {
		t.Fatalf("first batch events = %d, want 100", len(events))
	}
	for index, event := range events {
		wantPhase := "completed"
		if index%2 == 1 {
			wantPhase = "failed"
		}
		if event.OrgID != "org:acme" || event.RunID != fmt.Sprintf("%s%03d", prefix, index) || event.Phase != wantPhase {
			t.Fatalf("event %d = %+v, want ordered run/phase", index, event)
		}
	}
	svc.reapExpired(ctx)
	if remaining := reaperRunCount(t, svc, prefix); remaining != 0 {
		t.Fatalf("second batch remaining = %d, want 0", remaining)
	}
	events = reaperEvents(t, svc, prefix)
	if len(events) != 120 {
		t.Fatalf("drained events = %d, want 120", len(events))
	}
	seen := map[string]int{}
	for _, event := range events {
		seen[event.RunID]++
	}
	for index := 0; index < 120; index++ {
		id := fmt.Sprintf("%s%03d", prefix, index)
		if seen[id] != 1 {
			t.Fatalf("event count for %s = %d", id, seen[id])
		}
	}
	var steps int
	if err := svc.db.Pool.QueryRow(ctx, `SELECT count(*) FROM scaffold_run_steps WHERE run_id LIKE $1`, prefix+"%").Scan(&steps); err != nil || steps != 0 {
		t.Fatalf("steps after drained reap = %d, %v", steps, err)
	}
}

func TestRunRetentionConcurrentReapersDoNotDuplicateEvents(t *testing.T) {
	svc := newReaperEventService(t)
	ctx := context.Background()
	prefix := "run:concurrent-"
	seedReaperRuns(t, svc, prefix, 120)
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	for index := 0; index < 2; index++ {
		go func() {
			defer wg.Done()
			<-start
			svc.reapExpired(ctx)
		}()
	}
	close(start)
	wg.Wait()
	if remaining := reaperRunCount(t, svc, prefix); remaining != 0 {
		t.Fatalf("concurrent reapers remaining = %d, want 0", remaining)
	}
	events := reaperEvents(t, svc, prefix)
	if len(events) != 120 {
		t.Fatalf("concurrent reaped events = %d, want 120", len(events))
	}
	var duplicates int
	if err := svc.db.Pool.QueryRow(ctx, `SELECT count(*) FROM (
		SELECT payload->>'runId' AS run_id FROM outbox WHERE event_type=$1 AND payload->>'runId' LIKE $2
		GROUP BY run_id HAVING count(*) <> 1) d`, types.EventScaffoldRunReaped, prefix+"%").Scan(&duplicates); err != nil || duplicates != 0 {
		t.Fatalf("duplicate concurrent events = %d, %v", duplicates, err)
	}
}

func TestRunRetentionReaperOutboxFailureRollsBackBatch(t *testing.T) {
	svc := newReaperEventService(t)
	ctx := context.Background()
	prefix := "run:rollback-"
	seedReaperRuns(t, svc, prefix, 2)
	if _, err := svc.db.Pool.Exec(ctx, `CREATE OR REPLACE FUNCTION reject_scaffold_reaped_event() RETURNS trigger AS $$
		BEGIN
			IF NEW.event_type = 'scaffold.run_reaped' AND NEW.payload->>'runId' = 'run:rollback-001' THEN
				RAISE EXCEPTION 'injected reaped outbox failure';
			END IF;
			RETURN NEW;
		END $$ LANGUAGE plpgsql`); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.db.Pool.Exec(ctx, `CREATE TRIGGER reject_scaffold_reaped_event BEFORE INSERT ON outbox
		FOR EACH ROW EXECUTE FUNCTION reject_scaffold_reaped_event()`); err != nil {
		t.Fatal(err)
	}
	svc.reapExpired(ctx)
	if remaining := reaperRunCount(t, svc, prefix); remaining != 2 {
		t.Fatalf("failed outbox batch deleted rows: remaining %d", remaining)
	}
	if events := reaperEvents(t, svc, prefix); len(events) != 0 {
		t.Fatalf("failed outbox batch retained events: %+v", events)
	}
	if _, err := svc.db.Pool.Exec(ctx, `DROP TRIGGER reject_scaffold_reaped_event ON outbox`); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.db.Pool.Exec(ctx, `DROP FUNCTION reject_scaffold_reaped_event()`); err != nil {
		t.Fatal(err)
	}
	svc.reapExpired(ctx)
	if remaining := reaperRunCount(t, svc, prefix); remaining != 0 {
		t.Fatalf("clean retry remaining = %d", remaining)
	}
	if events := reaperEvents(t, svc, prefix); len(events) != 2 {
		t.Fatalf("clean retry events = %+v, want 2", events)
	}
}

func newReaperEventService(t *testing.T) *Service {
	t.Helper()
	f := newITFixture(t)
	auditStore := audit.NewStore()
	catSvc := catalog.NewService(f.db, catalog.NewStore(), nil, auditStore, nil)
	return NewService(f.db, NewStore(), auditStore, catSvc, Config{MaxAttempts: 5, GitOrg: "acme-platform", RunTTL: time.Hour}, slog.Default())
}

func seedReaperRuns(t *testing.T, svc *Service, prefix string, count int) {
	t.Helper()
	ctx := context.Background()
	if _, err := svc.db.Pool.Exec(ctx, `INSERT INTO scaffold_runs
		(id,org_id,template_item_id,template_version,display_name,phase,updated_at)
		SELECT $2||lpad(g::text,3,'0'),'org:acme','template:go-service','1','batch',
			CASE WHEN g%2=0 THEN 'completed' ELSE 'failed' END,
			now()-interval '2 hours'+(g*interval '1 second')
		FROM generate_series(0,$1-1) g`, count, prefix); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.db.Pool.Exec(ctx, `INSERT INTO scaffold_run_steps(run_id,name)
		SELECT id,'publish' FROM scaffold_runs WHERE id LIKE $1`, prefix+"%"); err != nil {
		t.Fatal(err)
	}
}

func reaperRunCount(t *testing.T, svc *Service, prefix string) int {
	t.Helper()
	var count int
	if err := svc.db.Pool.QueryRow(context.Background(), `SELECT count(*) FROM scaffold_runs WHERE id LIKE $1`, prefix+"%").Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func reaperEvents(t *testing.T, svc *Service, prefix string) []types.ScaffoldRunPayload {
	t.Helper()
	rows, err := svc.db.Pool.Query(context.Background(), `SELECT payload FROM outbox
		WHERE event_type=$1 AND payload->>'runId' LIKE $2 ORDER BY id`, types.EventScaffoldRunReaped, prefix+"%")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var events []types.ScaffoldRunPayload
	for rows.Next() {
		var raw json.RawMessage
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var payload types.ScaffoldRunPayload
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatal(err)
		}
		events = append(events, payload)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return events
}
