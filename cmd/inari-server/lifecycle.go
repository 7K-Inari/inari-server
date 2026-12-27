package main

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/7K-Inari/inari-server/internal/agentgateway"
)

// runtimeSupervisor owns long-running process goroutines and prevents new work
// from starting after shutdown has begun.
type runtimeSupervisor struct {
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	stopping bool
	wg       sync.WaitGroup
}

func newRuntimeSupervisor(parent context.Context) *runtimeSupervisor {
	ctx, cancel := context.WithCancel(parent)
	return &runtimeSupervisor{ctx: ctx, cancel: cancel}
}

func (s *runtimeSupervisor) Context() context.Context { return s.ctx }

func (s *runtimeSupervisor) Go(run func(context.Context)) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping {
		return false
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		run(s.ctx)
	}()
	return true
}

func (s *runtimeSupervisor) Stop() {
	s.mu.Lock()
	s.stopping = true
	s.cancel()
	s.mu.Unlock()
}

func (s *runtimeSupervisor) Wait(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type gatewayLifecycle interface {
	StopAdmission()
	Shutdown(context.Context) error
}

func waitForServerAndShutdown(
	ctx context.Context,
	srv, metricsServer *http.Server,
	metricsShutdown func(context.Context) error,
	gateway gatewayLifecycle,
	runtime *runtimeSupervisor,
	errCh <-chan error,
	timeout, delay time.Duration,
) error {
	var serveErr error
	select {
	case serveErr = <-errCh:
	case <-ctx.Done():
	}
	return errors.Join(serveErr, shutdownWithLifecycle(context.Background(), srv, metricsServer, metricsShutdown, gateway, runtime, timeout, delay))
}

func shutdownWithLifecycle(
	ctx context.Context,
	srv, metricsServer *http.Server,
	metricsShutdown func(context.Context) error,
	gateway gatewayLifecycle,
	runtime *runtimeSupervisor,
	timeout, delay time.Duration,
) error {
	gateway.StopAdmission()
	if !sleepLifecycle(ctx, delay) {
		return ctx.Err()
	}
	runtime.Stop()
	shutdownCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var errs []error
	if err := gateway.Shutdown(shutdownCtx); err != nil {
		errs = append(errs, err)
	}
	if err := runtime.Wait(shutdownCtx); err != nil {
		errs = append(errs, err)
	}
	if err := srv.Shutdown(shutdownCtx); err != nil {
		errs = append(errs, err)
	}
	if metricsServer != nil {
		if err := metricsServer.Shutdown(shutdownCtx); err != nil {
			errs = append(errs, err)
		}
	}
	if metricsShutdown != nil {
		if err := metricsShutdown(shutdownCtx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func sleepLifecycle(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// Ensure the concrete gateway remains the only production lifecycle implementation.
var _ gatewayLifecycle = (*agentgateway.Gateway)(nil)
