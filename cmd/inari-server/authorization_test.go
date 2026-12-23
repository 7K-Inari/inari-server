package main

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/authzrebuild"
	"github.com/7K-Inari/inari-server/internal/httpserver"
)

type retryingAuthorizationRebuilder struct {
	calls atomic.Int32
}

func (r *retryingAuthorizationRebuilder) RebuildAndVerify(context.Context) (authzrebuild.Report, error) {
	if r.calls.Add(1) == 1 {
		return authzrebuild.Report{}, errors.New("OpenFGA unavailable")
	}
	return authzrebuild.Report{Verified: true}, nil
}

func TestInitialAuthorizationSecurityFailurePreventsRebuildAndWriters(t *testing.T) {
	gate := httpserver.NewInitialReconciliationGate()
	rebuilder := &retryingAuthorizationRebuilder{}
	called := make(chan struct{})
	var once sync.Once
	var starts atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go runInitialAuthorization(ctx, gate, rebuilder, time.Hour, slog.Default(), func() { starts.Add(1) }, func(context.Context) error {
		once.Do(func() { close(called) })
		return errors.New("realm access token lifespan is invalid")
	})
	select {
	case <-called:
	case <-time.After(5 * time.Second):
		t.Fatal("production security check was not invoked")
	}
	cancel()
	if got := rebuilder.calls.Load(); got != 0 {
		t.Fatalf("rebuild ran before realm security; calls=%d", got)
	}
	if got := starts.Load(); got != 0 {
		t.Fatalf("writers started after failed realm security; starts=%d", got)
	}
	if err := gate.Ping(context.Background()); err == nil {
		t.Fatal("gate is ready after realm security failure")
	}
}

func TestInitialAuthorizationRetriesAndStartsWritersOnce(t *testing.T) {
	gate := httpserver.NewInitialReconciliationGate()
	if err := gate.Ping(context.Background()); err == nil {
		t.Fatal("gate is ready before initial reconciliation")
	}
	rebuilder := &retryingAuthorizationRebuilder{}
	ready := make(chan struct{})
	var starts atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go runInitialAuthorization(ctx, gate, rebuilder, time.Millisecond, slog.Default(), func() {
		starts.Add(1)
		close(ready)
	})
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("successful retry did not release initial writers")
	}
	if got := rebuilder.calls.Load(); got != 2 {
		t.Fatalf("rebuild calls = %d, want 2", got)
	}
	if got := starts.Load(); got != 1 {
		t.Fatalf("writer starts = %d, want 1", got)
	}
	if err := gate.Ping(context.Background()); err != nil {
		t.Fatalf("gate remains unready after verified rebuild: %v", err)
	}
}
