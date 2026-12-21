package agentgateway

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
)

// sessionHandle tracks one local stream and its cluster-wide fencing
// generation. Eviction is idempotent so notification, renewal, and shutdown
// paths may race without double-closing or double-cancelling.
type sessionHandle struct {
	id       string
	cancel   context.CancelFunc
	done     chan struct{}
	dispatch chan struct{}
	once     sync.Once
}

func (g *Gateway) admissionLock(clusterID string) *sync.Mutex {
	lock, _ := g.admissionLocks.LoadOrStore(clusterID, &sync.Mutex{})
	return lock.(*sync.Mutex)
}

// registerSession retains the local last-writer-wins fast path used by unit
// tests. Production admission goes through admitSession first.
func (g *Gateway) registerSession(clusterID string, cancel context.CancelFunc) *sessionHandle {
	return g.registerSessionWithID(clusterID, uuid.NewString(), cancel)
}

func (g *Gateway) registerSessionWithID(clusterID, sessionID string, cancel context.CancelFunc) *sessionHandle {
	h := &sessionHandle{id: sessionID, cancel: cancel, done: make(chan struct{}), dispatch: make(chan struct{}, 1)}
	g.sessionsMu.Lock()
	defer g.sessionsMu.Unlock()
	if g.sessions == nil {
		g.sessions = map[string]*sessionHandle{}
	}
	if old := g.sessions[clusterID]; old != nil {
		g.evictSession(old, "replaced")
	}
	g.sessions[clusterID] = h
	return h
}

// admitSession installs a new cluster-wide generation before registering the
// local stream. The per-cluster lock preserves database/local ordering on a
// pod; the database UPSERT provides cross-pod new-wins fencing.
func (g *Gateway) admitSession(ctx context.Context, clusterID string, cancel context.CancelFunc) (*sessionHandle, error) {
	if g.sessionStore == nil || g.db == nil {
		return nil, errors.New("agentgateway: session store is not configured")
	}
	if !g.admissionAllowed() {
		return nil, errors.New("agentgateway: gateway is draining")
	}
	// Admission may start the module before W4 wires the process lifecycle,
	// but a stream must never own the gateway-wide listener/renewal lifetime.
	// An explicit process-level Run call still supplies its own context.
	g.Run(context.Background())
	select {
	case <-g.listenerReady:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(2 * time.Second):
		// LISTEN is an optimization. Durable fallback remains authoritative.
	}
	lock := g.admissionLock(clusterID)
	lock.Lock()
	defer lock.Unlock()
	if !g.admissionAllowed() {
		return nil, errors.New("agentgateway: gateway is draining")
	}
	s, err := g.sessionStore.Acquire(ctx, clusterID, g.cfg.InstanceID, g.cfg.SessionTTL)
	if err != nil {
		return nil, err
	}
	h := g.registerSessionWithID(clusterID, s.SessionID, cancel)
	g.sessionEvent(ctx, "acquire", "acquired")
	return h, nil
}

func (g *Gateway) localSession(clusterID string) *sessionHandle {
	g.sessionsMu.Lock()
	defer g.sessionsMu.Unlock()
	return g.sessions[clusterID]
}

func (g *Gateway) evictSession(h *sessionHandle, reason string) {
	if h == nil {
		return
	}
	h.once.Do(func() {
		close(h.done)
		h.cancel()
		g.sessionEvent(context.Background(), "evict", reason)
	})
}

// hasLiveSession uses the cluster-wide unexpired directory whenever a store
// is configured. Local-only fallback is limited to storeless unit tests.
func (g *Gateway) hasLiveSession(clusterID string) bool {
	if g.sessionStore == nil {
		return g.localSession(clusterID) != nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	live, err := g.sessionStore.HasLive(ctx, clusterID)
	if err != nil {
		slog.Warn("agentgateway: check cluster-wide session presence", "cluster", clusterID, "error", err)
		return false
	}
	return live
}

// unregisterSession removes h only if it is still current locally.
func (g *Gateway) unregisterSession(clusterID string, h *sessionHandle) {
	g.sessionsMu.Lock()
	defer g.sessionsMu.Unlock()
	if g.sessions[clusterID] == h {
		delete(g.sessions, clusterID)
	}
}

func (g *Gateway) releaseSession(clusterID string, h *sessionHandle) {
	if h == nil || g.sessionStore == nil {
		return
	}
	if g.isShuttingDown() {
		select {
		case <-h.done:
			// Shutdown evicts every handle in its batch snapshot before the
			// stream's deferred release runs, so the batch owns that release.
			return
		default:
			// A non-evicted handle can be an admission that registered after
			// Shutdown's snapshot. Its rejected Connect must release the row
			// itself rather than leaving false presence until the TTL.
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := g.sessionStore.Release(ctx, clusterID, h.id, g.cfg.InstanceID); err != nil {
		slog.Warn("agentgateway: release session generation", "cluster", clusterID, "error", err)
	}
	g.signalPresence(clusterID)
}

func (g *Gateway) renewSessions(ctx context.Context) {
	started := time.Now()
	g.sessionsMu.Lock()
	handles := make([]*sessionHandle, 0, len(g.sessions))
	ids := make([]string, 0, len(g.sessions))
	for _, h := range g.sessions {
		handles = append(handles, h)
		ids = append(ids, h.id)
	}
	g.sessionsMu.Unlock()
	if len(ids) == 0 || g.sessionStore == nil {
		return
	}
	renewed, err := g.sessionStore.RenewOwned(ctx, g.cfg.InstanceID, ids, g.cfg.SessionTTL)
	if err != nil {
		if g.metrics != nil {
			g.metrics.SessionRenewal(ctx, 0, 0, time.Since(started), err)
		}
		return
	}
	live := make(map[string]struct{}, len(renewed))
	for _, s := range renewed {
		live[s.SessionID] = struct{}{}
	}
	lost := 0
	for _, h := range handles {
		if _, ok := live[h.id]; !ok {
			lost++
			g.evictSession(h, "lost_generation")
		}
	}
	if g.metrics != nil {
		g.metrics.SessionRenewal(ctx, len(renewed), lost, time.Since(started), nil)
	}
}
