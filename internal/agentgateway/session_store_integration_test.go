//go:build integration

package agentgateway

import (
	"context"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/audit"
)

func newPeerGateway(t *testing.T, r *rig) *Gateway {
	t.Helper()
	peer := NewGateway(r.db, r.registry, r.clients, r.caps, audit.NewStore(), Config{})
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = peer.Shutdown(ctx)
	})
	return peer
}

func TestCrossPodSessionReplacementDrainsPreviousOwner(t *testing.T) {
	r := newRig(t, false)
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
	peer := newPeerGateway(t, r)
	metrics := &sessionRecordingMetrics{}
	r.gw.WithMetrics(metrics)

	hA, err := r.gw.admitSession(ctx, cluster.ID, func() {})
	if err != nil {
		t.Fatal(err)
	}
	hB, err := peer.admitSession(ctx, cluster.ID, func() {})
	if err != nil {
		t.Fatal(err)
	}
	if hA.id == hB.id {
		t.Fatal("each admission must install a distinct fencing generation")
	}
	select {
	case <-hA.done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("previous owner's stream was not drained after cross-pod replacement")
	}
	var sessionID string
	if err := r.db.Pool.QueryRow(ctx, `SELECT session_id FROM agent_sessions WHERE cluster_id = $1`, cluster.ID).Scan(&sessionID); err != nil {
		t.Fatal(err)
	}
	if sessionID != hB.id {
		t.Fatalf("stored generation = %s, want replacement %s", sessionID, hB.id)
	}
	observations := waitForOwnershipObservations(t, metrics, 1)
	if len(observations) != 1 || observations[0].err != nil || observations[0].duration < 0 {
		t.Fatalf("notification ownership observations = %+v, want one successful eviction", observations)
	}
}

func TestCountLiveReflectsLeaseExpiryReplacementAndRestartAcrossStores(t *testing.T) {
	r := newRig(t, false)
	ctx := context.Background()
	storeA := r.gw.sessionStore
	storeB := newPeerGateway(t, r).sessionStore
	before, err := storeA.CountLive(ctx)
	if err != nil {
		t.Fatal(err)
	}
	clusterA := activeClusterForSessions(t, r)
	clusterB := activeClusterNamedForSessions(t, r, "kind-expired")
	clusterC := activeClusterNamedForSessions(t, r, "kind-peer")
	for clusterID, expiry := range map[string]string{
		clusterA: "now() + interval '1 minute'",
		clusterB: "now() - interval '1 minute'",
		clusterC: "now() + interval '1 minute'",
	} {
		if _, err := r.db.Pool.Exec(ctx, `INSERT INTO agent_sessions
			(cluster_id, session_id, owner_instance, created_at, renewed_at, expires_at)
			VALUES ($1, gen_random_uuid(), 'pod-a', now(), now(), `+expiry+`)`, clusterID); err != nil {
			t.Fatal(err)
		}
	}
	for name, store := range map[string]sessionStore{"original": storeA, "peer": storeB, "restart": newPostgresSessionStore(r.db)} {
		count, err := store.CountLive(ctx)
		if err != nil {
			t.Fatalf("%s CountLive: %v", name, err)
		}
		if count != before+2 {
			t.Errorf("%s CountLive = %d, want %d (expired row excluded)", name, count, before+2)
		}
	}
	if _, err := r.db.Pool.Exec(ctx, `UPDATE agent_sessions SET expires_at = now() - interval '1 second' WHERE cluster_id = $1`, clusterA); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.Pool.Exec(ctx, `UPDATE agent_sessions SET session_id = gen_random_uuid(), owner_instance = 'pod-b', created_at = now() WHERE cluster_id = $1`, clusterC); err != nil {
		t.Fatal(err)
	}
	countA, err := storeA.CountLive(ctx)
	if err != nil {
		t.Fatal(err)
	}
	countB, err := storeB.CountLive(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if countA != before+1 || countB != countA {
		t.Fatalf("after expiry/replacement counts A/B = %d/%d, want %d", countA, countB, before+1)
	}
	if _, err := r.db.Pool.Exec(ctx, `DELETE FROM agent_sessions WHERE cluster_id = $1`, clusterC); err != nil {
		t.Fatal(err)
	}
	count, err := storeA.CountLive(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if count != before {
		t.Fatalf("after release CountLive = %d, want %d", count, before)
	}
}

func TestCurrentBatchReturnsLeaseTimestampsInOneLookup(t *testing.T) {
	r := newRig(t, false)
	ctx := context.Background()
	clusterA := activeClusterForSessions(t, r)
	clusterB := activeClusterNamedForSessions(t, r, "kind-batch")
	for _, clusterID := range []string{clusterA, clusterB} {
		if _, err := r.db.Pool.Exec(ctx, `INSERT INTO agent_sessions
			(cluster_id, session_id, owner_instance, created_at, renewed_at, expires_at)
			VALUES ($1, gen_random_uuid(), 'pod-a', now(), now(), now() + interval '1 minute')`, clusterID); err != nil {
			t.Fatal(err)
		}
	}
	current, err := r.gw.sessionStore.CurrentBatch(ctx, []string{clusterA, clusterB, "cluster:missing"})
	if err != nil {
		t.Fatal(err)
	}
	if len(current) != 2 {
		t.Fatalf("CurrentBatch rows = %d, want 2", len(current))
	}
	for _, clusterID := range []string{clusterA, clusterB} {
		row, ok := current[clusterID]
		if !ok || row.CreatedAt.IsZero() || row.ExpiresAt.IsZero() || row.SessionID == "" {
			t.Errorf("CurrentBatch[%s] = %+v, present=%v", clusterID, row, ok)
		}
	}
}

func TestHasLiveSessionUsesClusterWideDirectory(t *testing.T) {
	r := newRig(t, false)
	ctx := context.Background()
	cluster, err := r.registry.CreateCluster(ctx, "user-1", "org:1", "kind-dev", nil)
	if err != nil {
		t.Fatal(err)
	}
	peer := newPeerGateway(t, r)
	if _, err := r.db.Pool.Exec(ctx, `INSERT INTO agent_sessions
		(cluster_id, session_id, owner_instance, expires_at)
		VALUES ($1, gen_random_uuid(), 'another-pod', now() + interval '1 minute')`, cluster.ID); err != nil {
		t.Fatal(err)
	}
	if !peer.hasLiveSession(cluster.ID) {
		t.Fatal("non-owner pod must see the unexpired cluster-wide agent session")
	}
}
