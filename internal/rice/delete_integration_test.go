//go:build integration

package rice

import (
	"context"
	"testing"

	"github.com/7K-Inari/inari-server/internal/adoption"
)

func TestFinalizedProposalCannotBeDeletedDirectly(t *testing.T) {
	store, _ := newRiceStore(t)
	ctx := context.Background()
	proposal, err := store.Create(ctx, CreateInput{OwnerScope: "organization", OrgID: "org:a", Title: "Final",
		Population: "active_users", Window: adoption.Window24h, Actor: "engineer"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpdateScores(ctx, "organization", "org:a", proposal.ID, 1, 2, 80, 4, "manager"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Finalize(ctx, "organization", "org:a", proposal.ID, 2, "manager"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.database.Pool.Exec(ctx, `DELETE FROM rice_proposals WHERE id=$1`, proposal.ID); err == nil {
		t.Error("direct finalized proposal delete succeeded and erased immutable history")
	}
	got, err := store.Get(ctx, "organization", "org:a", proposal.ID)
	if err != nil {
		t.Fatalf("finalized proposal/history missing after rejected delete: %v", err)
	}
	if got.CurrentRevision != 3 || got.Status != "finalized" {
		t.Errorf("proposal after delete attempt = %+v", got)
	}
}
