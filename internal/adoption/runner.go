package adoption

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

type Runner struct {
	store    *Store
	service  *Service
	interval time.Duration
	batch    int
	now      func() time.Time
}

func NewRunner(store *Store, service *Service, interval time.Duration, batch int) *Runner {
	return &Runner{store: store, service: service, interval: interval, batch: batch, now: time.Now}
}

func (r *Runner) RunOnce(ctx context.Context) (returnErr error) {
	defer func() {
		if returnErr == nil || r == nil || r.store == nil {
			return
		}
		code := "refresh_failed"
		if errors.Is(returnErr, ErrRefreshGenerationChanged) {
			code = "repair_pending"
		}
		if err := r.store.PublishRefreshFailure(context.WithoutCancel(ctx), code); err != nil {
			slog.ErrorContext(ctx, "adoption refresh failure could not be recorded", "error", err)
		}
		slog.ErrorContext(ctx, "adoption refresh failed", "code", code, "error", returnErr)
	}()
	if r == nil || r.store == nil || r.service == nil {
		return fmt.Errorf("adoption: runner dependencies are required")
	}
	if r.interval <= 0 || r.interval > 5*time.Minute || r.batch < 1 || r.batch > 500 {
		return fmt.Errorf("adoption: invalid runner interval or batch")
	}
	now := r.now().UTC()
	from := now.Add(-35 * 24 * time.Hour)
	result, err := r.store.Backfill(ctx, BackfillRequest{From: from, To: now, Batch: r.batch, MaxBatches: 100, UseIncrementalCursor: true})
	if err != nil {
		return fmt.Errorf("adoption: refresh source ingestion: %w", err)
	}
	if !result.Complete {
		return fmt.Errorf("adoption: source ingestion exceeded bounded refresh batches; persisted cursors will resume next pass")
	}
	// Revisit the retained source window with independent persisted cursors so
	// commits that become visible behind a live cursor are eventually recovered.
	// An incomplete reconciliation cycle resumes next pass without blocking the
	// complete live-cursor refresh above.
	if _, err := r.store.Backfill(ctx, BackfillRequest{From: from, To: now, Batch: r.batch, MaxBatches: 100, UseIncrementalCursor: true, Reconcile: true}); err != nil {
		return fmt.Errorf("adoption: reconcile retained sources: %w", err)
	}
	asOf := BucketStart(now)
	generation, err := r.store.RefreshWithGeneration(ctx, asOf)
	if err != nil {
		return err
	}
	states, err := r.service.FeatureStates(ctx)
	if err != nil {
		return err
	}
	if err := r.store.PublishFeatureStates(ctx, asOf, states); err != nil {
		return err
	}
	if err := r.store.PublishDaily(ctx, asOf, states); err != nil {
		return err
	}
	return r.store.PublishRefreshSuccess(ctx, asOf, generation)
}

// Run executes an immediate pass and then the configured schedule. Leader
// election is owned by the caller's existing leader-leased runtime.
func (r *Runner) Run(ctx context.Context) {
	if err := r.RunOnce(ctx); err != nil {
		slog.DebugContext(ctx, "initial adoption refresh did not complete", "error", err)
	}
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.RunOnce(ctx); err != nil {
				slog.DebugContext(ctx, "scheduled adoption refresh did not complete", "error", err)
			}
		}
	}
}
