//go:build integration

package adoption

import (
	"context"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/planlimits"
)

func TestScheduledFailurePreservesLastSuccessAndPublishesError(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	now := time.Now().UTC()
	service := NewService(store, planlimits.NewEvaluator(planlimits.UnlimitedProvider{}, ""))
	service.now = func() time.Time { return now }
	runner := NewRunner(store, service, time.Minute, 100)
	runner.now = func() time.Time { return now }
	if err := runner.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	before, err := store.RefreshState(ctx)
	if err != nil || before.LastSuccessAt == nil || before.SourceWatermark == nil {
		t.Fatalf("successful refresh state = %+v, err=%v", before, err)
	}
	failing := NewService(store, failingPlanLimits{})
	failing.now = func() time.Time { return now.Add(time.Minute) }
	failedRunner := NewRunner(store, failing, time.Minute, 100)
	failedRunner.now = func() time.Time { return now.Add(time.Minute) }
	if err := failedRunner.RunOnce(ctx); err == nil {
		t.Fatal("failing plan evaluator did not fail refresh")
	}
	after, err := store.RefreshState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if after.LastErrorCode == "" || after.LastAttemptAt == nil {
		t.Fatalf("scheduled failure was not recorded: %+v", after)
	}
	if after.LastSuccessAt == nil || !after.LastSuccessAt.Equal(*before.LastSuccessAt) ||
		after.SourceWatermark == nil || !after.SourceWatermark.Equal(*before.SourceWatermark) {
		t.Fatalf("failure replaced last good refresh: before=%+v after=%+v", before, after)
	}
}
