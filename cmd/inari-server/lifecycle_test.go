package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

type recordingGatewayLifecycle struct {
	mu     sync.Mutex
	events []string
	err    error
}

func (g *recordingGatewayLifecycle) record(event string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.events = append(g.events, event)
}
func (g *recordingGatewayLifecycle) StopAdmission() { g.record("stop_admission") }
func (g *recordingGatewayLifecycle) Shutdown(context.Context) error {
	g.record("gateway_shutdown")
	return g.err
}

func TestShutdownWithLifecycleStopsAdmissionAndWaits(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	gateway := &recordingGatewayLifecycle{}
	runtime := newRuntimeSupervisor(context.Background())
	workerStopped := make(chan struct{})
	if !runtime.Go(func(ctx context.Context) {
		<-ctx.Done()
		close(workerStopped)
	}) {
		t.Fatal("runtime rejected initial worker")
	}
	if err := shutdownWithLifecycle(context.Background(), ts.Config, nil, nil, gateway, runtime, time.Second, 5*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	select {
	case <-workerStopped:
	default:
		t.Fatal("runtime worker was not stopped")
	}
	if len(gateway.events) != 2 || gateway.events[0] != "stop_admission" || gateway.events[1] != "gateway_shutdown" {
		t.Fatalf("gateway events = %v", gateway.events)
	}
	if _, err := ts.Client().Get(ts.URL); err == nil {
		t.Fatal("HTTP server still accepts requests")
	}
	if runtime.Go(func(context.Context) {}) {
		t.Fatal("runtime accepted new work after shutdown")
	}
}

func TestShutdownWithLifecycleClosesMetricsAndFlushesProvider(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	metricsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	gateway := &recordingGatewayLifecycle{}
	runtime := newRuntimeSupervisor(context.Background())
	providerErr := errors.New("provider flush failed")
	providerCalled := false
	shutdown := func(context.Context) error {
		providerCalled = true
		return providerErr
	}
	err := shutdownWithLifecycle(context.Background(), app.Config, metricsServer.Config, shutdown, gateway, runtime, time.Second, 0)
	if !errors.Is(err, providerErr) {
		t.Fatalf("shutdown error = %v, want provider error", err)
	}
	if !providerCalled {
		t.Fatal("metrics provider was not flushed")
	}
	for name, client := range map[string]*http.Client{"application": app.Client(), "metrics": metricsServer.Client()} {
		url := app.URL
		if name == "metrics" {
			url = metricsServer.URL
		}
		if _, err := client.Get(url); err == nil {
			t.Errorf("%s HTTP server still accepts requests", name)
		}
	}
}

func TestWaitForServerAndShutdownJoinsListenError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	gateway := &recordingGatewayLifecycle{}
	runtime := newRuntimeSupervisor(context.Background())
	serveErr := errors.New("listener failed")
	errCh := make(chan error, 1)
	errCh <- serveErr

	err := waitForServerAndShutdown(context.Background(), ts.Config, nil, nil, gateway, runtime, errCh, time.Second, 0)
	if !errors.Is(err, serveErr) {
		t.Fatalf("shutdown error = %v, want listener error", err)
	}
	if len(gateway.events) != 2 || gateway.events[0] != "stop_admission" || gateway.events[1] != "gateway_shutdown" {
		t.Fatalf("gateway events = %v", gateway.events)
	}
	if _, err := ts.Client().Get(ts.URL); err == nil {
		t.Fatal("HTTP server still accepts requests")
	}
}

func TestShutdownWithLifecycleJoinsErrorsAndBoundsWait(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	gatewayErr := errors.New("release failed")
	gateway := &recordingGatewayLifecycle{err: gatewayErr}
	runtime := newRuntimeSupervisor(context.Background())
	release := make(chan struct{})
	runtime.Go(func(context.Context) {
		<-release
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err := shutdownWithLifecycle(ctx, ts.Config, nil, nil, gateway, runtime, 20*time.Millisecond, 0)
	if !errors.Is(err, gatewayErr) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("shutdown error = %v, want gateway and deadline errors", err)
	}
	close(release)
	waitCtx, waitCancel := context.WithTimeout(context.Background(), time.Second)
	defer waitCancel()
	if err := runtime.Wait(waitCtx); err != nil {
		t.Fatal(err)
	}
}
