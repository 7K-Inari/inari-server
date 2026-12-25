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
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations (id, slug, display_name, keycloak_org_id) VALUES ('org:e2e', 'e2e-org', 'E2E', 'kc-e2e')`); err != nil {
		t.Fatal(err)
	}
	full, err := GenerateFleet(validCapturedShape(), "e2e-directed-load", "org:e2e")
	if err != nil {
		t.Fatal(err)
	}
	filtered, err := filterDirectedFixture(full, full.Clusters[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := SeedFixture(ctx, database, filtered); err != nil {
		t.Fatal(err)
	}
	clusterID := filtered.Clusters[0].ID
	if _, err := database.Pool.Exec(ctx, `INSERT INTO agent_sessions (cluster_id, session_id, owner_instance, created_at, renewed_at, expires_at) VALUES ($1, $2, $3, now(), now(), now() + interval '30 seconds')`, clusterID, "00000000-0000-0000-0000-000000000001", "owner-a"); err != nil {
		t.Fatal(err)
	}
	observation, err := waitDirectedOwner(ctx, database, clusterID, "owner-a", time.Second)
	if err != nil {
		t.Fatalf("valid owner observation rejected: %v", err)
	}
	if !observation.Live || observation.OwnerInstance != "owner-a" || observation.SessionID == "" || observation.GenerationSHA256() == "" {
		t.Fatalf("invalid observation %+v", observation)
	}
	if _, err := waitDirectedOwner(ctx, database, clusterID, "owner-b", 50*time.Millisecond); err == nil {
		t.Fatal("wrong selected owner passed")
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE agent_sessions SET expires_at = now() - interval '1 second' WHERE cluster_id = $1`, clusterID); err != nil {
		t.Fatal(err)
	}
	if _, err := observeDirectedSession(ctx, database, clusterID); err == nil {
		t.Fatal("expired session passed")
	}
}
