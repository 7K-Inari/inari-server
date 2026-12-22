package db

import (
	"context"
	"time"
)

// PoolStats is a point-in-time pgxpool.Stat snapshot.
type PoolStats struct {
	Component Component

	MaxConns          int32
	TotalConns        int32
	AcquiredConns     int32
	IdleConns         int32
	ConstructingConns int32

	AcquireCount         int64
	AcquireDuration      time.Duration
	EmptyAcquireCount    int64
	CanceledAcquireCount int64
}

// PoolMetrics receives bounded, non-blocking pool snapshots.
type PoolMetrics interface {
	RecordPoolStats(context.Context, PoolStats)
}

// PoolStats returns the current pool statistics.
func (d *DB) PoolStats() PoolStats {
	if d == nil || d.Pool == nil {
		return PoolStats{}
	}
	stats := d.Pool.Stat()
	return PoolStats{
		Component:            d.component,
		MaxConns:             stats.MaxConns(),
		TotalConns:           stats.TotalConns(),
		AcquiredConns:        stats.AcquiredConns(),
		IdleConns:            stats.IdleConns(),
		ConstructingConns:    stats.ConstructingConns(),
		AcquireCount:         stats.AcquireCount(),
		AcquireDuration:      stats.AcquireDuration(),
		EmptyAcquireCount:    stats.EmptyAcquireCount(),
		CanceledAcquireCount: stats.CanceledAcquireCount(),
	}
}

// RecordPoolMetrics emits one snapshot when a sink is configured.
func (d *DB) RecordPoolMetrics(ctx context.Context, sink PoolMetrics) {
	if d == nil || d.Pool == nil || sink == nil {
		return
	}
	sink.RecordPoolStats(ctx, d.PoolStats())
}
