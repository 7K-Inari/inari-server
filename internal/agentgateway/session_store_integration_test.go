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
