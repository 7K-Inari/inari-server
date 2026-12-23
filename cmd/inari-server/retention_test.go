package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/audit"
)

type recordingOutboxPruner struct {
	calls   int
	deleted []int
	skipped []int
	batches []int
	errAt   int
}

func (p *recordingOutboxPruner) Prune(_ context.Context, policy audit.RetentionPolicy) (audit.RetentionResult, error) {
	p.calls++
	p.batches = append(p.batches, policy.Batch)
	if p.errAt == p.calls {
		return audit.RetentionResult{}, errors.New("database unavailable")
	}
	deleted := 0
	if p.calls-1 < len(p.deleted) {
		deleted = p.deleted[p.calls-1]
	}
	skipped := 0
	if p.calls-1 < len(p.skipped) {
		skipped = p.skipped[p.calls-1]
	}
	return audit.RetentionResult{Deleted: deleted, SkippedActive: skipped}, nil
}

func TestPruneOutboxHistoryIsBoundedAndStopsAtShortPage(t *testing.T) {
	worker := &recordingOutboxPruner{deleted: []int{5, 5, 2, 5}}
	if err := pruneOutboxHistory(context.Background(), worker, 720*time.Hour, 5, 4); err != nil {
		t.Fatal(err)
	}
	if worker.calls != 3 {
		t.Fatalf("prune calls = %d, want 3", worker.calls)
	}
	for _, batch := range worker.batches {
		if batch != 5 {
			t.Fatalf("unbounded prune batch %d", batch)
		}
	}
}

func TestPruneOutboxHistoryContinuesAfterFullPageWithSkippedRows(t *testing.T) {
	worker := &recordingOutboxPruner{deleted: []int{1, 5}, skipped: []int{4, 0}}
	if err := pruneOutboxHistory(context.Background(), worker, 720*time.Hour, 5, 2); err != nil {
		t.Fatal(err)
	}
	if worker.calls != 2 {
		t.Fatalf("prune calls = %d, want 2 after a full mixed page", worker.calls)
	}
}

func TestPruneOutboxHistoryStopsOnError(t *testing.T) {
	worker := &recordingOutboxPruner{deleted: []int{5}, errAt: 2}
	if err := pruneOutboxHistory(context.Background(), worker, time.Hour, 5, 4); err == nil {
		t.Fatal("prune error was discarded")
	}
	if worker.calls != 2 {
		t.Fatalf("prune calls after error = %d, want 2", worker.calls)
	}
}
