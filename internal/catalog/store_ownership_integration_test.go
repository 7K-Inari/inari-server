//go:build integration

package catalog_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/catalog"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/7K-Inari/inari-server/internal/types"
	"github.com/jackc/pgx/v5"
)

func TestCatalogItemOwnershipRoundTripImmutabilityAndDeletion(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	for _, org := range []struct{ id, slug string }{{"org:acme", "acme"}, {"org:other", "other"}} {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES($1,$2,$3,$4)`, org.id, org.slug, org.slug, "kc-"+org.slug); err != nil {
			t.Fatal(err)
		}
	}
	store := catalog.NewStore()
	global := &types.CatalogItem{ID: "core/global", Source: types.CatalogSourceCurated, Name: "global", SnapshotPresent: true}
	owned := &types.CatalogItem{ID: "component:acme--payments", Source: types.CatalogSourcePlatform, Name: "payments", OrgID: "org:acme", SnapshotPresent: true}
	if err := store.UpsertItem(ctx, database.Pool, global); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertItem(ctx, database.Pool, owned); err != nil {
		t.Fatal(err)
	}
	gotGlobal, err := store.GetItem(ctx, database.Pool, global.ID)
	if err != nil || gotGlobal.OrgID != "" {
		t.Fatalf("global item ownership = %q, %v; want empty platform-global ownership", gotGlobal.OrgID, err)
	}
	gotOwned, err := store.GetItem(ctx, database.Pool, owned.ID)
	if err != nil || gotOwned.OrgID != "org:acme" {
		t.Fatalf("owned item ownership = %q, %v; want org:acme", gotOwned.OrgID, err)
	}

	for _, test := range []struct {
		name   string
		itemID string
		orgID  string
	}{
		{name: "cross organization transfer", itemID: owned.ID, orgID: "org:other"},
		{name: "organization to global promotion", itemID: owned.ID, orgID: ""},
		{name: "global to organization promotion", itemID: global.ID, orgID: "org:acme"},
	} {
		t.Run(test.name, func(t *testing.T) {
			conflict := &types.CatalogItem{ID: test.itemID, Source: types.CatalogSourceCurated, Name: "conflict", OrgID: test.orgID, SnapshotPresent: true}
			err := store.UpsertItem(ctx, database.Pool, conflict)
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), "ownership") {
				t.Fatalf("UpsertItem ownership conflict error = %v, want immutable ownership error", err)
			}
		})
	}

	unchanged := *owned
	unchanged.DisplayName = "Updated without ownership change"
	if err := store.UpsertItem(ctx, database.Pool, &unchanged); err != nil {
		t.Fatalf("same-owner update rejected: %v", err)
	}

	replacement := replacementFor("core", "sha256:"+strings.Repeat("d", 64), "stable")
	replacement.Items[0].ID = owned.ID
	replacement.Items[0].OrgID = ""
	replacement.Versions[0].ItemID = owned.ID
	err = database.WithTx(ctx, func(tx pgx.Tx) error { return store.ReplaceSource(ctx, tx, replacement) })
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "ownership") {
		t.Fatalf("ReplaceSource ownership conflict error = %v, want immutable ownership error", err)
	}
	gotOwned, err = store.GetItem(ctx, database.Pool, owned.ID)
	if err != nil || gotOwned.OrgID != "org:acme" || !gotOwned.SnapshotPresent {
		t.Fatalf("failed ReplaceSource changed owned item: %+v, %v", gotOwned, err)
	}

	if _, err := database.Pool.Exec(ctx, `DELETE FROM organizations WHERE id=$1`, "org:acme"); err != nil {
		t.Fatal(err)
	}
	_, err = store.GetItem(ctx, database.Pool, owned.ID)
	if !errors.Is(err, catalog.ErrItemNotFound) {
		t.Fatalf("owned item after organization deletion error = %v, want ErrItemNotFound; deletion must not promote to global", err)
	}
}
