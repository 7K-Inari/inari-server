//go:build integration

package rice

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/adoption"
	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
)

func TestRealReachSurvivesStaleRefreshAndDetailRetention(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations (id,slug,display_name,keycloak_org_id)
		VALUES ('org:a','a','A','kc-a')`); err != nil {
		t.Fatal(err)
	}
	asOf := time.Now().UTC().Truncate(5 * time.Minute)
	adoptionStore := adoption.NewStore(database)
	if _, err := adoptionStore.RecordFact(ctx, adoption.Fact{Key: "read-only", OrgID: "org:a", ActorSubject: "reader",
		Kind: adoption.FactUserActivity, OccurredAt: asOf.Add(-time.Minute), Source: "server_activity", SourceReference: "listCatalog:read-only",
		AttributionSource: "authenticated_resource_ownership", RuleVersion: adoption.RuleVersion}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE adoption_refresh_state SET coverage_start=$1 WHERE id=1`, asOf.Add(-61*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	generation, err := adoptionStore.RefreshWithGeneration(ctx, asOf)
	if err != nil {
		t.Fatal(err)
	}
	if err := adoptionStore.PublishRefreshSuccess(ctx, asOf, generation); err != nil {
		t.Fatal(err)
	}
	service := adoption.NewService(adoptionStore, nil)
	store := NewStore(database, audit.NewStore()).WithReachEvaluator(AdoptionReachEvaluator{Service: service})
	store.now = func() time.Time { return asOf.Add(time.Minute) }
	proposal, err := store.Create(ctx, CreateInput{OwnerScope: "organization", OrgID: "org:a", Title: "Retain exact reach",
		Population: "active_users", Window: adoption.Window24h, Actor: "engineer"})
	if err != nil {
		t.Fatal(err)
	}
	if proposal.Head.Reach == nil || proposal.Head.Reach.Value != 1 || !proposal.Head.Reach.AggregateAsOf.Equal(asOf) {
		t.Fatalf("initial Reach = %+v, want one at %s", proposal.Head.Reach, asOf)
	}
	beforeReach, err := json.Marshal(proposal.Head.Reach)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE adoption_refresh_state SET last_success_at=$1 WHERE id=1`, time.Now().Add(-6*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RefreshReach(ctx, "organization", "org:a", proposal.ID, 1, "active_users", adoption.Window24h, "engineer"); !errors.Is(err, ErrReachUnavailable) {
		t.Fatalf("stale Reach refresh error = %v, want ErrReachUnavailable", err)
	}
	unchanged, err := store.Get(ctx, "organization", "org:a", proposal.ID)
	if err != nil {
		t.Fatal(err)
	}
	afterStale, _ := json.Marshal(unchanged.Head.Reach)
	if unchanged.CurrentRevision != 1 || string(afterStale) != string(beforeReach) {
		t.Fatalf("stale refresh mutated proposal %+v", unchanged)
	}
	assertAuditCount(t, store, proposal.ID, 1)
	state, err := adoptionStore.RefreshState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := adoptionStore.PublishRefreshSuccess(ctx, asOf, state.FactGeneration); err != nil {
		t.Fatal(err)
	}
	proposal, err = store.UpdateScores(ctx, "organization", "org:a", proposal.ID, 1, 2, 80, 4, "manager")
	if err != nil {
		t.Fatal(err)
	}
	proposal, err = store.Finalize(ctx, "organization", "org:a", proposal.ID, 2, "manager")
	if err != nil {
		t.Fatal(err)
	}
	beforeHistory, _, err := store.RevisionsPage(ctx, "organization", "org:a", proposal.ID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	beforeHistoryJSON, _ := json.Marshal(beforeHistory)
	if _, err := adoptionStore.PruneRetention(ctx, asOf.Add(36*24*time.Hour), 500); err != nil {
		t.Fatal(err)
	}
	afterHistory, _, err := store.RevisionsPage(ctx, "organization", "org:a", proposal.ID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	afterHistoryJSON, _ := json.Marshal(afterHistory)
	if string(afterHistoryJSON) != string(beforeHistoryJSON) {
		t.Fatalf("revision/Reach history changed across detail retention\nbefore=%s\nafter=%s", beforeHistoryJSON, afterHistoryJSON)
	}
	if _, err := database.Pool.Exec(ctx, `DELETE FROM rice_reach_snapshots WHERE proposal_id=$1`, proposal.ID); err == nil {
		t.Fatal("direct Reach snapshot delete succeeded")
	}
	assertAuditCount(t, store, proposal.ID, 3)
}
