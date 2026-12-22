package db

import (
	"context"
	"testing"
)

type recordingPoolMetrics struct {
	calls int
	stats PoolStats
}

func (r *recordingPoolMetrics) RecordPoolStats(_ context.Context, stats PoolStats) {
	r.calls++
	r.stats = stats
}

func TestRecordPoolMetrics(t *testing.T) {
	pool, err := newLazyTestPool(DefaultPoolConfig(ComponentServer))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	database := &DB{Pool: pool, component: ComponentServer}
	sink := &recordingPoolMetrics{}
	database.RecordPoolMetrics(context.Background(), sink)
	if sink.calls != 1 {
		t.Fatalf("calls = %d, want 1", sink.calls)
	}
	if sink.stats.Component != ComponentServer || sink.stats.MaxConns != 20 {
		t.Fatalf("stats = %+v", sink.stats)
	}
	database.RecordPoolMetrics(context.Background(), nil)
	if sink.calls != 1 {
		t.Fatal("nil sink emitted another snapshot")
	}
}
