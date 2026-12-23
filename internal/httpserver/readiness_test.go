package httpserver

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type readinessFunc func(context.Context) error

func (f readinessFunc) Ping(ctx context.Context) error { return f(ctx) }

func TestCompositeReadiness(t *testing.T) {
	for _, tc := range []struct {
		name      string
		failureAt int
	}{
		{name: "all ready", failureAt: -1},
		{name: "postgres unavailable", failureAt: 0},
		{name: "OpenFGA incompatible", failureAt: 1},
		{name: "initial reconciliation failed", failureAt: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls [3]atomic.Int32
			checkers := make([]ReadinessChecker, 3)
			for i := range checkers {
				i := i
				checkers[i] = readinessFunc(func(context.Context) error {
					calls[i].Add(1)
					if i == tc.failureAt {
						return errors.New("dependency failed")
					}
					return nil
				})
			}
			err := NewCompositeReadiness(checkers...).Ping(context.Background())
			if tc.failureAt >= 0 && err == nil {
				t.Fatal("failed dependency must make readiness fail")
			}
			if tc.failureAt < 0 && err != nil {
				t.Fatalf("all dependencies ready: %v", err)
			}
			for i := range calls {
				if calls[i].Load() != 1 {
					t.Errorf("checker %d calls = %d, want 1", i, calls[i].Load())
				}
			}
		})
	}
	if err := NewCompositeReadiness(nil).Ping(context.Background()); err == nil {
		t.Fatal("nil dependency must not be silently ready")
	}
}

func TestInitialReconciliationGate(t *testing.T) {
	gate := NewInitialReconciliationGate()
	if err := gate.Ping(context.Background()); err == nil {
		t.Fatal("gate must start pending")
	}
	calls := 0
	failure := errors.New("rebuild failed")
	if err := gate.RunInitial(context.Background(), func(context.Context) error {
		calls++
		return failure
	}); !errors.Is(err, failure) {
		t.Fatalf("RunInitial error = %v", err)
	}
	if err := gate.Ping(context.Background()); err == nil {
		t.Fatal("failed initial reconciliation must block readiness")
	}
	if err := gate.RunInitial(context.Background(), func(context.Context) error {
		calls++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := gate.Ping(context.Background()); err != nil {
		t.Fatalf("successful reconciliation must open readiness: %v", err)
	}
	if err := gate.RunInitial(context.Background(), func(context.Context) error {
		calls++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("reconciliation calls = %d, want failure plus one retry", calls)
	}
}

func TestInitialReconciliationGateSingleFlight(t *testing.T) {
	gate := NewInitialReconciliationGate()
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	reconcile := func(context.Context) error {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		return nil
	}
	const workers = 6
	var wg sync.WaitGroup
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = gate.RunInitial(context.Background(), reconcile)
		}()
	}
	<-started
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("reconciliation calls = %d, want single-flight", calls.Load())
	}
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestCompositeReadinessIncludesKeycloakSecurity(t *testing.T) {
	ready := readinessFunc(func(context.Context) error { return nil })
	failed := readinessFunc(func(context.Context) error { return errors.New("token lifespan drift") })
	err := NewCompositeReadiness(ready, ready, ready, failed).Ping(context.Background())
	if err == nil || !strings.Contains(err.Error(), "keycloak_security") || !strings.Contains(err.Error(), "token lifespan drift") {
		t.Fatalf("readiness error = %v, want named Keycloak security failure", err)
	}
}

func TestReadyzCompositeFailureAndHealthzProcessOnly(t *testing.T) {
	var calls atomic.Int32
	down := readinessFunc(func(context.Context) error {
		calls.Add(1)
		return errors.New("down")
	})
	srv := newTestServer(t, stubValidator{}, NewCompositeReadiness(down, NewInitialReconciliationGate()))
	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || calls.Load() != 0 {
		t.Fatalf("healthz invoked dependencies: status=%d calls=%d", resp.StatusCode, calls.Load())
	}
	resp, err = http.Get(srv.URL + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || calls.Load() != 1 {
		t.Fatalf("readyz: status=%d calls=%d", resp.StatusCode, calls.Load())
	}
}
