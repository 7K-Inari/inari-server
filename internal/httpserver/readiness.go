package httpserver

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

const readinessCheckTimeout = 5 * time.Second

// CompositeReadiness evaluates all required dependencies. A failure in any
// component fails readiness; liveness never invokes this checker.
type CompositeReadiness struct {
	checkers []ReadinessChecker
}

func NewCompositeReadiness(checkers ...ReadinessChecker) *CompositeReadiness {
	return &CompositeReadiness{checkers: checkers}
}

func (r *CompositeReadiness) Ping(ctx context.Context) error {
	if len(r.checkers) == 0 {
		return fmt.Errorf("readiness: no dependencies configured")
	}
	ctx, cancel := context.WithTimeout(ctx, readinessCheckTimeout)
	defer cancel()
	names := []string{"postgresql", "openfga", "initial_reconciliation", "keycloak_security"}
	errCh := make(chan error, len(r.checkers))
	var wg sync.WaitGroup
	for i, checker := range r.checkers {
		name := fmt.Sprintf("dependency_%d", i)
		if i < len(names) {
			name = names[i]
		}
		if checker == nil {
			errCh <- fmt.Errorf("readiness: %s is not configured", name)
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := checker.Ping(ctx); err != nil {
				errCh <- fmt.Errorf("readiness: %s: %w", name, err)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	var errs []error
	for err := range errCh {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// InitialReconciliationGate tracks the first critical reconciliation. HTTP
// probes only inspect its state; they never execute the rebuild.
type InitialReconciliationGate struct {
	mu        sync.Mutex
	running   bool
	succeeded bool
	err       error
	done      chan struct{}
}

func NewInitialReconciliationGate() *InitialReconciliationGate {
	return &InitialReconciliationGate{}
}

// RunInitial single-flights one critical reconciliation attempt. Failed
// attempts remain not-ready and may be retried by a later call.
func (g *InitialReconciliationGate) RunInitial(ctx context.Context, reconcile func(context.Context) error) error {
	if reconcile == nil {
		return fmt.Errorf("readiness: initial reconciliation is not configured")
	}
	g.mu.Lock()
	if g.succeeded {
		g.mu.Unlock()
		return nil
	}
	if g.running {
		done := g.done
		g.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-done:
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.succeeded {
			return nil
		}
		if g.err != nil {
			return g.err
		}
		return fmt.Errorf("readiness: initial reconciliation is pending")
	}
	g.running = true
	g.done = make(chan struct{})
	done := g.done
	g.mu.Unlock()

	err := reconcile(ctx)

	g.mu.Lock()
	g.err = err
	g.succeeded = err == nil
	g.running = false
	close(done)
	g.mu.Unlock()
	return err
}

// Ping reports pending or failed initial reconciliation without running work.
func (g *InitialReconciliationGate) Ping(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.succeeded {
		return nil
	}
	if g.running {
		return fmt.Errorf("readiness: initial reconciliation is running")
	}
	if g.err != nil {
		return fmt.Errorf("readiness: initial reconciliation failed: %w", g.err)
	}
	return fmt.Errorf("readiness: initial reconciliation has not completed")
}
