//go:build integration

package agentfleet

import (
	"context"
	"testing"

	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
)

func TestFixtureSeedAssertDeletePreservesUnrelatedRows(t *testing.T) {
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
	if _, err := database.Pool.Exec(ctx, `INSERT INTO clusters (id, org_id, name, state) VALUES ('sentinel-cluster', 'org:e2e', 'sentinel', 'active')`); err != nil {
		t.Fatal(err)
	}
	fixture, err := GenerateFleet(validCapturedShape(), "e2e-it-load", "org:e2e")
	if err != nil {
		t.Fatal(err)
	}
	fixture.Dataset.Agents = fixture.Dataset.Agents[:2]
	fixture.Clusters = fixture.Clusters[:2]
	fixture.Instances = fixture.Instances[:100]
	if err := SeedFixture(ctx, database, fixture); err != nil {
		t.Fatal(err)
	}
	if err := AssertFixture(ctx, database, fixture); err != nil {
		t.Fatal(err)
	}
	if err := DeleteFixture(ctx, database, fixture); err != nil {
		t.Fatal(err)
	}
	if err := AssertFixture(ctx, database, fixture); err == nil {
		t.Fatal("deleted fixture still passes assertion")
	}
	var sentinel int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM clusters WHERE id = 'sentinel-cluster' AND state = 'active'`).Scan(&sentinel); err != nil || sentinel != 1 {
		t.Fatalf("unrelated sentinel changed: count=%d err=%v", sentinel, err)
	}
}
