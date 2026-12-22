//go:build integration

package db

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPoolSaturationWithDedicatedListeners(t *testing.T) {
	dsn := startPostgres(t)
	ctx := context.Background()
	database, err := ConnectWithPoolConfig(ctx, dsn("inari"), DefaultPoolConfig(ComponentServer))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	eventListener, err := database.Pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer eventListener.Release()
	if _, err := eventListener.Exec(ctx, "LISTEN inari_outbox_events"); err != nil {
		t.Fatal(err)
	}
	agentListener, err := database.Pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer agentListener.Release()
	for _, channel := range []string{"inari_agent_sessions", "inari_agent_commands"} {
		if _, err := agentListener.Exec(ctx, "LISTEN "+channel); err != nil {
			t.Fatal(err)
		}
	}

	held := make([]*pgxpool.Conn, 0, DefaultPoolConfig(ComponentServer).QueryCapacity())
	defer func() {
		for _, conn := range held {
			conn.Release()
		}
	}()
	for range DefaultPoolConfig(ComponentServer).QueryCapacity() {
		conn, err := database.Pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, conn)
	}

	stats := database.PoolStats()
	if stats.Component != ComponentServer || stats.MaxConns != 20 || stats.AcquiredConns != 20 {
		t.Fatalf("saturated stats = %+v", stats)
	}
	before := stats
	acquireCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	_, err = database.Pool.Acquire(acquireCtx)
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("extra acquire error = %v, want context deadline", err)
	}
	if after := database.PoolStats(); after.AcquireCount != before.AcquireCount || after.AcquireDuration != before.AcquireDuration {
		t.Fatalf("failed acquire changed success metrics: before=%+v after=%+v", before, after)
	}

	acquireCtx, cancel = context.WithTimeout(ctx, time.Second)
	defer cancel()
	type acquireResult struct {
		conn *pgxpool.Conn
		err  error
	}
	recovered := make(chan acquireResult, 1)
	go func() {
		conn, err := database.Pool.Acquire(acquireCtx)
		recovered <- acquireResult{conn: conn, err: err}
	}()
	time.Sleep(50 * time.Millisecond)
	held[0].Release()
	held = held[1:]
	result := <-recovered
	cancel()
	if result.err != nil {
		t.Fatalf("acquire did not recover after release: %v", result.err)
	}
	result.conn.Release()
	after := database.PoolStats()
	if after.AcquireCount <= before.AcquireCount || after.AcquireDuration <= before.AcquireDuration {
		t.Fatalf("successful recovery did not advance acquire metrics: before=%+v after=%+v", before, after)
	}
	if after.EmptyAcquireCount <= before.EmptyAcquireCount {
		t.Fatalf("empty acquire count did not record recovery from an empty pool: before=%d after=%d", before.EmptyAcquireCount, after.EmptyAcquireCount)
	}

	observer, err := ConnectWithPoolConfig(ctx, dsn("inari"), DefaultPoolConfig(ComponentTool))
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close()
	var listeners int
	if err := observer.Pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
		WHERE application_name='inari-server' AND query LIKE 'LISTEN %'`).Scan(&listeners); err != nil {
		t.Fatal(err)
	}
	if listeners != 2 {
		t.Fatalf("LISTEN connections = %d, want exactly 2", listeners)
	}
}
