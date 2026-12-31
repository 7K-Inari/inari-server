package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/7K-Inari/inari-server/internal/adoption"
	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/config"
)

type outboxPruner interface {
	Prune(context.Context, audit.RetentionPolicy) (audit.RetentionResult, error)
}

func pruneOutboxHistory(ctx context.Context, worker outboxPruner, age time.Duration, batch, maxBatches int) error {
	for range maxBatches {
		result, err := worker.Prune(ctx, audit.RetentionPolicy{Before: time.Now().Add(-age), Batch: batch})
		if err != nil {
			return err
		}
		if result.Deleted+result.SkippedActive < batch {
			return nil
		}
	}
	return nil
}

type adoptionRetentionAdapter struct {
	store           *adoption.Store
	detailRetention time.Duration
}

func (a adoptionRetentionAdapter) PruneAdoptionRetention(ctx context.Context, now time.Time, batch int) (int, error) {
	result, err := a.store.PruneRetentionPolicy(ctx, now, batch, a.detailRetention)
	return result.Processed, err
}

func runOutboxRetention(ctx context.Context, worker outboxPruner, cfg *config.Config, log *slog.Logger) {
	if !cfg.OutboxRetentionEnabled {
		return
	}
	ticker := time.NewTicker(cfg.OutboxRetentionInterval)
	defer ticker.Stop()
	for {
		if err := pruneOutboxHistory(ctx, worker, cfg.OutboxRetentionAge, cfg.OutboxRetentionBatch, cfg.OutboxRetentionMaxBatches); err != nil && ctx.Err() == nil {
			log.Warn("outbox retention pass failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
