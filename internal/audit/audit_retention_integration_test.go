//go:build integration

package audit_test

import (
	"context"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/audit"
)

func TestPruneAuditRetentionArchivesBeforeDeleting(t *testing.T) {
	database := workerDB(t)
	ctx := context.Background()
	store := audit.NewStore()
	for _, row := range []struct {
		id, action, created string
	}{
		{"00000000-0000-0000-0000-000000000001", "old.one", "now()-interval '96 hours'"},
		{"00000000-0000-0000-0000-000000000002", "old.two", "now()-interval '72 hours'"},
		{"00000000-0000-0000-0000-000000000003", "recent", "now()"},
	} {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO audit_events(id,org_id,actor,action,object_type,object_id,created_at)
			VALUES($1::uuid,'org:1','system',$2,'test',$1::text,`+row.created+`)`, row.id, row.action); err != nil {
			t.Fatal(err)
		}
	}
	hotBefore := time.Now().Add(-24 * time.Hour)
	archiveBefore := time.Now().Add(-120 * time.Hour)
	for i, want := range []int{1, 1, 0} {
		got, err := store.PruneAuditRetention(ctx, database, hotBefore, archiveBefore, 1)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("batch %d = %d, want %d", i, got, want)
		}
	}
	var live, archived int
	if err := database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM audit_events),
		(SELECT count(*) FROM audit_archive)`).Scan(&live, &archived); err != nil {
		t.Fatal(err)
	}
	if live != 1 || archived != 2 {
		t.Fatalf("live/archive = %d/%d, want 1/2", live, archived)
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE audit_archive SET archived_at=now()-interval '121 hours'`); err != nil {
		t.Fatal(err)
	}
	got, err := store.PruneAuditRetention(ctx, database, hotBefore, archiveBefore, 500)
	if err != nil {
		t.Fatal(err)
	}
	if got != 2 {
		t.Fatalf("archive prune = %d, want 2", got)
	}
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_archive`).Scan(&archived); err != nil {
		t.Fatal(err)
	}
	if archived != 0 {
		t.Fatalf("archive remaining = %d", archived)
	}
}
