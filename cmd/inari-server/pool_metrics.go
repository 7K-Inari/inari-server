package main

import (
	"context"
	"time"

	"github.com/7K-Inari/inari-server/internal/db"
)

// runPoolMetrics emits non-blocking point-in-time pgx snapshots until shutdown.
func runPoolMetrics(ctx context.Context, database *db.DB, interval time.Duration, sink db.PoolMetrics) {
	if database == nil || sink == nil {
		return
	}
	database.RecordPoolMetrics(ctx, sink)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			database.RecordPoolMetrics(ctx, sink)
		}
	}
}
