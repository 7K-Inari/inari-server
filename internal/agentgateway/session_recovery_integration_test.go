//go:build integration

package agentgateway

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func activeClusterForSessions(t *testing.T, r *rig) string {
	t.Helper()
	ctx := context.Background()
	cluster, err := r.registry.CreateCluster(ctx, "user-1", "org:1", "kind-dev", nil)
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
