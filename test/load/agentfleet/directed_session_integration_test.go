//go:build integration

package agentfleet

import (
	"context"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
)

func TestDirectedSessionObserverUsesDatabaseLiveness(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO agent_sessions (cluster_id, session_id, owner_instance, created_at, renewed_at, expires_at) VALUES ($1, $2, $3, now(), now(), now() + interval '30 seconds')`, "cluster:directed", "00000000-0000-0000-0000-000000000001", "owner-a"); err != nil {
		t.Fatal(err)
	}
	observation, err := waitDirectedOwner(ctx, database, "cluster:directed", "owner-a", time.Second)
	if err != nil {
		t.Fatalf("valid owner observation rejected: %v", err)
	}
	if !observation.Live || observation.OwnerInstance != "owner-a" || observation.SessionID == "" || observation.GenerationSHA256() == "" {
		t.Fatalf("invalid observation %+v", observation)
	}
	if _, err := waitDirectedOwner(ctx, database, "cluster:directed", "owner-b", 50*time.Millisecond); err == nil {
		t.Fatal("wrong selected owner passed")
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE agent_sessions SET expires_at = now() - interval '1 second' WHERE cluster_id = $1`, "cluster:directed"); err != nil {
		t.Fatal(err)
	}
	if _, err := observeDirectedSession(ctx, database, "cluster:directed"); err == nil {
		t.Fatal("expired session passed")
	}
}
