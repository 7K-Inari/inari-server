package agentgateway

import (
	"context"
	"errors"
	"sync"
)

// Run starts the one pod listener and the set-based renewal loop. Stream
// admission also calls Run so the W3 module remains usable before W4 adds the
// explicit process-lifecycle wiring.
func (g *Gateway) Run(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	// Serialize startup with the shutdown transition so runCancel is either
	// visible to Shutdown or no goroutines are created after shutdown begins.
	g.lifecycleMu.Lock()
	defer g.lifecycleMu.Unlock()
	if g.shuttingDown {
		return
	}
	g.runOnce.Do(func() {
		if g.db == nil || g.sessionStore == nil {
			return
		}
		if g.listenerReady == nil {
			g.listenerReady = make(chan struct{})
		}
		runCtx, cancel := context.WithCancel(context.Background())
		g.runCancel = cancel
		loops := 2
		if g.metrics != nil {
			loops++
		}
		g.runWG.Add(loops)
		go func() {
			defer g.runWG.Done()
			g.commandNotifyLoop(runCtx, g.listenerReady)
		}()
		go func() {
			defer g.runWG.Done()
			g.renewalLoop(runCtx)
		}()
		if g.metrics != nil {
			go func() {
				defer g.runWG.Done()
				g.sessionMetricsLoop(runCtx)
			}()
		}
		go func() {
			select {
			case <-ctx.Done():
				cancel()
			case <-runCtx.Done():
			}
		}()
	})
}

func (g *Gateway) trackSession() bool {
	g.lifecycleMu.RLock()
	defer g.lifecycleMu.RUnlock()
	if !g.accepting || g.shuttingDown {
		return false
	}
	g.sessionsWG.Add(1)
	return true
}

func (g *Gateway) StopAdmission() {
	g.lifecycleMu.Lock()
	g.accepting = false
	g.lifecycleMu.Unlock()
}

func (g *Gateway) admissionAllowed() bool {
	g.lifecycleMu.RLock()
	defer g.lifecycleMu.RUnlock()
	return g.accepting && !g.shuttingDown
}

func (g *Gateway) isShuttingDown() bool {
	g.lifecycleMu.RLock()
	defer g.lifecycleMu.RUnlock()
	return g.shuttingDown
}

func waitForWG(ctx context.Context, wg *sync.WaitGroup) error {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Shutdown stops admission, closes local streams/listeners, and releases only
// generations still owned by this pod. Conditional SQL protects replacements.
func (g *Gateway) Shutdown(ctx context.Context) error {
	g.lifecycleMu.Lock()
	g.shuttingDown = true
	g.accepting = false
	g.lifecycleMu.Unlock()
	if g.runCancel != nil {
		g.runCancel()
	}
	g.sessionsMu.Lock()
	handles := make([]*sessionHandle, 0, len(g.sessions))
	ids := make([]string, 0, len(g.sessions))
	for _, h := range g.sessions {
		handles = append(handles, h)
		ids = append(ids, h.id)
	}
	g.sessionsMu.Unlock()
	for _, h := range handles {
		g.evictSession(h, "shutdown")
	}
	var errs []error
	if err := waitForWG(ctx, &g.sessionsWG); err != nil {
		errs = append(errs, err)
	}
	if err := waitForWG(ctx, &g.runWG); err != nil {
		errs = append(errs, err)
	}
	if g.sessionStore != nil {
		if err := g.sessionStore.ReleaseOwnedBatch(ctx, g.cfg.InstanceID, ids); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
