//go:build integration

package testutil

import (
	"context"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestSharedRedisReacquiresAfterKill(t *testing.T) {
	ctx := context.Background()
	endpoint, err := SharedRedis(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	t.Cleanup(func() {
		if err := TerminateShared(context.Background()); err != nil {
			t.Errorf("TerminateShared: %v", err)
		}
		if err := TerminateShared(context.Background()); err != nil {
			t.Errorf("second TerminateShared: %v", err)
		}
	})

	original := newSharedRedisTestClient(endpoint)
	t.Cleanup(func() { _ = original.Close() })
	if err := original.Ping(ctx).Err(); err != nil {
		t.Fatalf("ping original shared Redis: %v", err)
	}

	if err := KillSharedRedis(ctx); err != nil {
		t.Fatalf("KillSharedRedis: %v", err)
	}
	outageCtx, cancelOutage := context.WithTimeout(ctx, 2*time.Second)
	defer cancelOutage()
	if err := original.Ping(outageCtx).Err(); err == nil {
		t.Fatal("original Redis client still pings after KillSharedRedis, want an outage")
	}

	replacementEndpoint, err := SharedRedis(ctx)
	if err != nil {
		t.Fatalf("SharedRedis after KillSharedRedis: %v", err)
	}
	replacement := newSharedRedisTestClient(replacementEndpoint)
	t.Cleanup(func() { _ = replacement.Close() })
	if err := replacement.Ping(ctx).Err(); err != nil {
		t.Fatalf("SharedRedis after KillSharedRedis returned unusable endpoint %q (original %q): %v", replacementEndpoint, endpoint, err)
	}
	if err := replacement.Set(ctx, "testutil:reacquired", "ok", 0).Err(); err != nil {
		t.Fatalf("set key on replacement Redis: %v", err)
	}
	if got, err := replacement.Get(ctx, "testutil:reacquired").Result(); err != nil || got != "ok" {
		t.Fatalf("get key on replacement Redis = %q, %v; want %q, nil", got, err, "ok")
	}
}

func TestSharedRedisConcurrentReacquisition(t *testing.T) {
	ctx := context.Background()
	if _, err := SharedRedis(ctx); err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	t.Cleanup(func() {
		if err := TerminateShared(context.Background()); err != nil {
			t.Errorf("TerminateShared: %v", err)
		}
	})
	if err := KillSharedRedis(ctx); err != nil {
		t.Fatalf("KillSharedRedis: %v", err)
	}

	const callers = 8
	type result struct {
		endpoint string
		err      error
	}
	start := make(chan struct{})
	results := make(chan result, callers)
	for range callers {
		go func() {
			<-start
			endpoint, err := SharedRedis(ctx)
			if err == nil {
				client := newSharedRedisTestClient(endpoint)
				err = client.Ping(ctx).Err()
				_ = client.Close()
			}
			results <- result{endpoint: endpoint, err: err}
		}()
	}
	close(start)

	replacementEndpoint := ""
	for range callers {
		result := <-results
		if result.err != nil {
			t.Fatalf("concurrent SharedRedis/Ping: %v", result.err)
		}
		if replacementEndpoint == "" {
			replacementEndpoint = result.endpoint
		} else if result.endpoint != replacementEndpoint {
			t.Fatalf("concurrent SharedRedis endpoints = %q and %q, want one replacement", replacementEndpoint, result.endpoint)
		}
	}
}

func newSharedRedisTestClient(endpoint string) *redis.Client {
	return redis.NewClient(&redis.Options{
		Addr:         endpoint,
		DialTimeout:  time.Second,
		ReadTimeout:  time.Second,
		WriteTimeout: time.Second,
		MaxRetries:   -1,
	})
}
