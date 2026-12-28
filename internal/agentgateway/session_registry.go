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
	id             string
	clusterID      string
	cancel         context.CancelFunc
	done           chan struct{}
	dispatch       chan struct{}
	leaseMu        sync.RWMutex
	expiresAt      time.Time
	fencingStarted time.Time
	once           sync.Once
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

func newSessionHandle(clusterID, sessionID string, cancel context.CancelFunc) *sessionHandle {
	return &sessionHandle{id: sessionID, clusterID: clusterID, cancel: cancel, done: make(chan struct{}), dispatch: make(chan struct{}, 1)}
}

func (h *sessionHandle) setLeaseExpiry(expiresAt time.Time) {
	if expiresAt.IsZero() {
		return
	}
	h.leaseMu.Lock()
	h.expiresAt = expiresAt
	h.leaseMu.Unlock()
}

func (h *sessionHandle) leaseExpiry() time.Time {
	h.leaseMu.RLock()
	defer h.leaseMu.RUnlock()
	return h.expiresAt
}

func (g *Gateway) registerSessionWithID(clusterID, sessionID string, cancel context.CancelFunc) *sessionHandle {
	return g.registerSessionHandle(clusterID, newSessionHandle(clusterID, sessionID, cancel), time.Time{})
}

func (g *Gateway) registerAdmittedSession(clusterID string, lease *agentSession, cancel context.CancelFunc) *sessionHandle {
	h := newSessionHandle(clusterID, lease.SessionID, cancel)
	h.expiresAt = lease.ExpiresAt
	return g.registerSessionHandle(clusterID, h, lease.CreatedAt)
}

func (g *Gateway) registerSessionHandle(clusterID string, h *sessionHandle, replacementStarted time.Time) *sessionHandle {
	g.sessionsMu.Lock()
	defer g.sessionsMu.Unlock()
	if g.sessions == nil {
		g.sessions = map[string]*sessionHandle{}
	}
	if old := g.sessions[clusterID]; old != nil {
		g.evictSessionFrom(old, "replaced", replacementStarted)
	}
	g.sessions[clusterID] = h
	g.localSessions(context.Background(), len(g.sessions))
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
	acquireStarted := time.Now()
	s, err := g.sessionStore.Acquire(ctx, clusterID, g.cfg.InstanceID, g.cfg.SessionTTL)
	if err != nil {
		g.ownershipConvergence(context.WithoutCancel(ctx), nonNegativeDurationSince(acquireStarted), err)
		return nil, err
	}
	h := g.registerAdmittedSession(clusterID, s, cancel)
	g.sessionEvent(ctx, "acquire", "acquired")
	return h, nil
}

func (g *Gateway) localSession(clusterID string) *sessionHandle {
	g.sessionsMu.Lock()
	defer g.sessionsMu.Unlock()
	return g.sessions[clusterID]
}

func (g *Gateway) evictSession(h *sessionHandle, reason string) {
	g.evictSessionFrom(h, reason, time.Time{})
}

func (g *Gateway) evictSessionFrom(h *sessionHandle, reason string, started time.Time) {
	if h == nil {
		return
	}
	h.once.Do(func() {
		if !started.IsZero() {
			h.fencingStarted = started
		}
		close(h.done)
		h.cancel()
		if !h.fencingStarted.IsZero() {
			g.ownershipConvergence(context.Background(), nonNegativeDurationSince(h.fencingStarted), nil)
		}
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
		g.localSessions(context.Background(), len(g.sessions))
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
	handlesByID := make(map[string]*sessionHandle, len(g.sessions))
	for _, h := range g.sessions {
		handles = append(handles, h)
		ids = append(ids, h.id)
		handlesByID[h.id] = h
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
		if h := handlesByID[s.SessionID]; h != nil {
			h.setLeaseExpiry(s.ExpiresAt)
		}
	}
	lostHandles := make([]*sessionHandle, 0, len(handles))
	lostClusterIDs := make([]string, 0, len(handles))
	for _, h := range handles {
		if _, ok := live[h.id]; !ok {
			lostHandles = append(lostHandles, h)
			lostClusterIDs = append(lostClusterIDs, h.clusterID)
		}
	}
	current := map[string]agentSession{}
	lookupFailed := false
	if len(lostClusterIDs) > 0 {
		var lookupErr error
		current, lookupErr = g.sessionStore.CurrentBatch(ctx, lostClusterIDs)
		if lookupErr != nil {
			lookupFailed = true
			slog.Warn("agentgateway: reconcile lost session generations", "error", lookupErr)
		}
	}
	for _, h := range lostHandles {
		var started time.Time
		if !lookupFailed {
			if row, ok := current[h.clusterID]; ok {
				started = fencingStart(h, &row)
			} else {
				started = fencingStart(h, nil)
			}
		}
		g.evictSessionFrom(h, "lost_generation", started)
	}
	lost := len(lostHandles)
	if g.metrics != nil {
		g.metrics.SessionRenewal(ctx, len(renewed), lost, time.Since(started), nil)
	}
}
