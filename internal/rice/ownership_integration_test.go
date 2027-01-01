//go:build integration

package rice

import (
	"context"
	"testing"

	"github.com/7K-Inari/inari-server/internal/adoption"
)

func TestRiceStoreRequiresExactOwnership(t *testing.T) {
	store, _ := newRiceStore(t)
	ctx := context.Background()
	proposal, err := store.Create(ctx, CreateInput{OwnerScope: "organization", OrgID: "org:a", Title: "Owned",
		Population: "active_users", Window: adoption.Window24h, Actor: "engineer"})
	if err != nil {
		t.Fatal(err)
	}
	for _, ownership := range []struct {
		scope, orgID string
	}{{"organization", ""}, {"", ""}, {"", "org:a"}} {
		if _, err := store.Get(ctx, ownership.scope, ownership.orgID, proposal.ID); err == nil {
			t.Errorf("Get accepted wildcard ownership scope=%q org=%q", ownership.scope, ownership.orgID)
		}
	}
	if _, err := store.UpdateDraft(ctx, "organization", "", proposal.ID, 1, "Cross tenant", "", "attacker"); err == nil {
		t.Error("UpdateDraft accepted an empty organization ID")
	}
	got, err := store.Get(ctx, "organization", "org:a", proposal.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.CurrentRevision != 1 || got.Title != "Owned" {
		t.Errorf("wildcard mutation changed proposal to revision=%d title=%q", got.CurrentRevision, got.Title)
	}
}
