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
	orchestrator := &Orchestrator{database: database}
	if _, err := orchestrator.redeliverAckedCommands(ctx, []string{fixture.Clusters[0].ID}); err == nil {
		t.Fatal("redelivery without an actual ACKed command row passed")
	}
	commandID := "e2e-it-load-command"
	if _, err := database.Pool.Exec(ctx, `INSERT INTO agent_commands (id, cluster_id, type, payload, status) VALUES ($1, $2, 'load-sync', '{}', 'acked')`, commandID, fixture.Clusters[0].ID); err != nil {
		t.Fatal(err)
	}
	commands, err := orchestrator.redeliverAckedCommands(ctx, []string{fixture.Clusters[0].ID})
	if err != nil || len(commands) != 1 || commands[0].CommandID != commandID {
		t.Fatalf("redelivery = %+v, err=%v", commands, err)
	}
	var pending int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM agent_commands WHERE id = $1 AND status = 'pending'`, commandID).Scan(&pending); err != nil || pending != 1 {
		t.Fatalf("redelivered row count = %d, err=%v", pending, err)
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE agent_commands SET status = 'acked', updated_at = updated_at + interval '1 millisecond' WHERE id = $1`, commandID); err != nil {
		t.Fatal(err)
	}
	acked, err := orchestrator.waitCommandAcks(ctx, commands, 2)
	if err != nil || acked != 1 || !commands[0].TerminalACKAt.After(commands[0].RedeliveredAt) {
		t.Fatalf("fresh terminal ACKs = %d, command=%+v, err=%v", acked, commands[0], err)
	}
	var rowCount int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM agent_commands WHERE id = $1`, commandID).Scan(&rowCount); err != nil || rowCount != 1 {
		t.Fatalf("command row effects count = %d, err=%v", rowCount, err)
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
