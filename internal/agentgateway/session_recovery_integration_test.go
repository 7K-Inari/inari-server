//go:build integration

package agentgateway

import (
	"context"
	"fmt"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	agentv1connect "github.com/7K-Inari/inari-api/gen/go/inari/agent/v1/agentv1connect"

	"github.com/7K-Inari/inari-server/internal/authn"
)

func activeClusterForSessions(t *testing.T, r *rig) string {
	t.Helper()
	return activeClusterNamedForSessions(t, r, "kind-dev")
}

func activeClusterNamedForSessions(t *testing.T, r *rig, name string) string {
	t.Helper()
	ctx := context.Background()
	cluster, err := r.registry.CreateCluster(ctx, "user-1", "org:1", name, nil)
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := r.registry.IssueToken(ctx, "user-1", cluster.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.gw.RegisterCluster(ctx, registerReq(token)); err != nil {
		t.Fatal(err)
	}
	return cluster.ID
}

func TestStaleReleaseAndRenewalCannotClobberReplacement(t *testing.T) {
	r := newRig(t, false)
	ctx := context.Background()
	clusterID := activeClusterForSessions(t, r)
	peer := newPeerGateway(t, r)
	hA := mustAdmitSession(t, r.gw, clusterID)
	hB := mustAdmitSession(t, peer, clusterID)
	select {
	case <-hA.done:
	case <-time.After(2 * time.Second):
		t.Fatal("first generation was not fenced")
	}
	r.gw.releaseSession(clusterID, hA)
	renewed, err := r.gw.sessionStore.RenewOwned(ctx, r.gw.cfg.InstanceID, []string{hA.id}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(renewed) != 0 {
		t.Fatalf("stale generation renewed: %+v", renewed)
	}
	current, err := peer.sessionStore.Current(ctx, clusterID)
	if err != nil {
		t.Fatal(err)
	}
	if current.SessionID != hB.id {
		t.Fatalf("current generation = %s, want %s", current.SessionID, hB.id)
	}
}

func TestLostSessionNotificationRecoversOnRenewal(t *testing.T) {
	r := newRig(t, false)
	metrics := &sessionRecordingMetrics{}
	r.gw.WithMetrics(metrics)
	clusterID := activeClusterForSessions(t, r)
	r.gw.cfg.SessionRenewInterval = 20 * time.Millisecond
	r.gw.cfg.SessionRenewJitter = 0
	hA := mustAdmitSession(t, r.gw, clusterID)

	// Stop only the listener and its original renewal loop, then run renewal
	// without LISTEN to model a persistent notification-loss window.
	r.gw.runCancel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := waitForWG(ctx, &r.gw.runWG); err != nil {
		t.Fatal(err)
	}
	renewCtx, stopRenew := context.WithCancel(context.Background())
	defer stopRenew()
	go r.gw.renewalLoop(renewCtx)

	peer := newPeerGateway(t, r)
	mustAdmitSession(t, peer, clusterID)
	select {
	case <-hA.done:
	case <-time.After(time.Second):
		t.Fatal("notification loss did not converge on the set-based renewal pass")
	}
	observations := waitForOwnershipObservations(t, metrics, 1)
	if len(observations) != 1 || observations[0].err != nil || observations[0].duration < 0 {
		t.Fatalf("renewal-fallback ownership observations = %+v, want one successful eviction", observations)
	}
}

func TestSessionTTLExpiresPresenceAndAllowsTakeover(t *testing.T) {
	r := newRig(t, false)
	clusterID := activeClusterForSessions(t, r)
	r.gw.cfg.SessionTTL = 80 * time.Millisecond
	r.gw.cfg.SessionRenewInterval = time.Hour
	hA := mustAdmitSession(t, r.gw, clusterID)
	peer := newPeerGateway(t, r)
	if !peer.hasLiveSession(clusterID) {
		t.Fatal("new unexpired generation is not present")
	}
	time.Sleep(120 * time.Millisecond)
	if peer.hasLiveSession(clusterID) {
		t.Fatal("expired generation must not report cluster-wide presence")
	}
	hB := mustAdmitSession(t, peer, clusterID)
	r.gw.releaseSession(clusterID, hA)
	current, err := peer.sessionStore.Current(context.Background(), clusterID)
	if err != nil {
		t.Fatal(err)
	}
	if current.SessionID != hB.id {
		t.Fatalf("stale release after TTL replaced current generation %s", current.SessionID)
	}
}

func TestSessionListenerReconnectsAndDrains(t *testing.T) {
	r := newRig(t, false)
	ctx := context.Background()
	clusterID := activeClusterForSessions(t, r)
	hA := mustAdmitSession(t, r.gw, clusterID)
	var pid int
	if err := r.db.Pool.QueryRow(ctx, `SELECT pid FROM pg_stat_activity
		WHERE datname = current_database() AND query LIKE 'LISTEN %' AND pid <> pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.Pool.Exec(ctx, `SELECT pg_terminate_backend($1)`, pid); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		var newPID int
		err := r.db.Pool.QueryRow(ctx, `SELECT pid FROM pg_stat_activity
			WHERE datname = current_database() AND query LIKE 'LISTEN %' AND pid <> pg_backend_pid()`).Scan(&newPID)
		if err == nil && newPID != pid {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("session listener did not re-LISTEN after connection loss")
		}
		time.Sleep(25 * time.Millisecond)
	}
	peer := newPeerGateway(t, r)
	mustAdmitSession(t, peer, clusterID)
	select {
	case <-hA.done:
	case <-time.After(2 * time.Second):
		t.Fatal("reconnected listener did not drain the fenced generation")
	}
}

func TestDelayedSessionNotificationDoesNotDrainCurrentGeneration(t *testing.T) {
	r := newRig(t, false)
	clusterID := activeClusterForSessions(t, r)
	peer := newPeerGateway(t, r)
	hA := mustAdmitSession(t, r.gw, clusterID)
	hB := mustAdmitSession(t, peer, clusterID)
	select {
	case <-hA.done:
	case <-time.After(2 * time.Second):
		t.Fatal("first generation was not fenced")
	}
	peer.handleSessionNotification(context.Background(), fmt.Sprintf(
		`{"clusterId":%q,"sessionId":%q,"ownerInstance":%q}`, clusterID, hA.id, r.gw.cfg.InstanceID))
	select {
	case <-hB.done:
		t.Fatal("stale delayed notification drained the current generation")
	default:
	}
}

func TestGracefulShutdownStopsAdmissionAndReleasesOnlyOwnedGeneration(t *testing.T) {
	r := newRig(t, false)
	clusterID := activeClusterForSessions(t, r)
	peer := newPeerGateway(t, r)
	mustAdmitSession(t, r.gw, clusterID)
	r.gw.StopAdmission()
	if _, err := r.gw.admitSession(context.Background(), clusterID, func() {}); err == nil {
		t.Fatal("admission succeeded after StopAdmission")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := r.gw.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if peer.hasLiveSession(clusterID) {
		t.Fatal("gracefully released generation remains present")
	}
	hB := mustAdmitSession(t, peer, clusterID)
	current, err := peer.sessionStore.Current(context.Background(), clusterID)
	if err != nil {
		t.Fatal(err)
	}
	if current.SessionID != hB.id {
		t.Fatalf("peer generation = %s, want %s", current.SessionID, hB.id)
	}
}

func waitForSessionLeaseRenewal(t *testing.T, h *sessionHandle) {
	t.Helper()
	previous := h.leaseExpiry()
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		if h.leaseExpiry().After(previous) {
			return
		}
		select {
		case <-h.done:
			t.Fatal("session was drained while waiting for lease renewal")
		case <-timeout.C:
			t.Fatalf("session lease was not renewed before timeout; expiry = %s, want after %s", h.leaseExpiry(), previous)
		case <-ticker.C:
		}
	}
}

func TestFirstStreamCancellationDoesNotStopGatewayLifecycle(t *testing.T) {
	r := newRig(t, false)
	clusterID := activeClusterForSessions(t, r)
	r.gw.cfg.SessionTTL = 30 * time.Second
	r.gw.cfg.SessionRenewInterval = 20 * time.Millisecond
	r.gw.cfg.SessionRenewJitter = 0

	firstCtx, cancelFirst := context.WithCancel(context.Background())
	first, err := r.gw.admitSession(firstCtx, clusterID, func() {})
	if err != nil {
		t.Fatal(err)
	}
	second, err := r.gw.admitSession(context.Background(), clusterID, func() {})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-first.done:
	case <-time.After(time.Second):
		t.Fatal("second generation did not replace the first")
	}
	cancelFirst()

	// A per-stream cancellation must not terminate the pod's listener/renewal
	// goroutines. On the broken lifecycle this wait succeeds immediately.
	waitCtx, cancelWait := context.WithTimeout(context.Background(), 75*time.Millisecond)
	defer cancelWait()
	if err := waitForWG(waitCtx, &r.gw.runWG); err == nil {
		t.Fatal("first stream cancellation stopped the gateway runtime")
	}
	waitForSessionLeaseRenewal(t, second)
	if !r.gw.hasLiveSession(clusterID) {
		t.Fatal("second generation was not renewed after the first stream cancelled")
	}
	select {
	case <-second.done:
		t.Fatal("second generation was drained without a replacement")
	default:
	}

	peer := newPeerGateway(t, r)
	peerGeneration := mustAdmitSession(t, peer, clusterID)
	select {
	case <-second.done:
	case <-time.After(time.Second):
		t.Fatal("listener did not drain the second generation after peer takeover")
	}

	// A later stream on the original pod must still admit, notify its peer,
	// and participate in the same renewal loop.
	third, err := r.gw.admitSession(context.Background(), clusterID, func() {})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-peerGeneration.done:
	case <-time.After(time.Second):
		t.Fatal("future admission did not notify and drain the peer generation")
	}
	waitForSessionLeaseRenewal(t, third)
	if !r.gw.hasLiveSession(clusterID) {
		t.Fatal("future generation was not renewed")
	}
	select {
	case <-third.done:
		t.Fatal("future generation was drained without a replacement")
	default:
	}
}

type blockingAcquireStore struct {
	sessionStore
	entered chan struct{}
	proceed chan struct{}
}

func (s *blockingAcquireStore) Acquire(ctx context.Context, clusterID, ownerInstance string, ttl time.Duration) (*agentSession, error) {
	close(s.entered)
	select {
	case <-s.proceed:
		return s.sessionStore.Acquire(ctx, clusterID, ownerInstance, ttl)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestConnectAdmissionLosingShutdownReleasesAcquiredGeneration(t *testing.T) {
	r := newRig(t, false)
	clusterID := activeClusterForSessions(t, r)
	store := &blockingAcquireStore{
		sessionStore: r.gw.sessionStore,
		entered:      make(chan struct{}),
		proceed:      make(chan struct{}),
	}
	r.gw.sessionStore = store
	ctx := context.WithValue(context.Background(), agentIdentityKey{}, &authn.Identity{ClusterID: clusterID})
	connectDone := make(chan error, 1)
	go func() {
		connectDone <- r.gw.Connect(ctx, agentv1connect.EventStreamServiceConnectServerStream{})
	}()
	select {
	case <-store.entered:
	case <-time.After(time.Second):
		t.Fatal("Connect did not reach Acquire")
	}

	// Shutdown snapshots no local handle while Acquire is paused. Once the
	// acquisition resumes, registration loses to shutdown and must release its
	// own generation rather than leaving false cluster-wide presence.
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelShutdown()
	if err := r.gw.Shutdown(shutdownCtx); err != nil {
		t.Fatal(err)
	}
	close(store.proceed)
	select {
	case err := <-connectDone:
		if connect.CodeOf(err) != connect.CodeUnavailable {
			t.Fatalf("Connect error = %v, want unavailable", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Connect did not finish after shutdown")
	}
	if r.gw.hasLiveSession(clusterID) {
		t.Fatal("rejected admission left a live agent_sessions generation")
	}
}
