//go:build integration

package iam

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/catalog"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/types"
)

func BenchmarkSQLResourceResolverCatalogSelector(b *testing.B) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		b.Skipf("testcontainers unavailable: %v", err)
	}
	dsn, err := pg.CreateDatabase(ctx, fmt.Sprintf("it_bench_iam_%d", time.Now().UnixNano()))
	if err != nil {
		b.Fatal(err)
	}
	database, err := db.Connect(ctx, dsn)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(database.Close)
	if err := database.Migrate(ctx); err != nil {
		b.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES('org:acme','acme','Acme','kc-acme')`); err != nil {
		b.Fatal(err)
	}
	store := catalog.NewStore()
	for index := range 128 {
		item := &types.CatalogItem{ID: fmt.Sprintf("core/item-%03d", index), Source: types.CatalogSourceCurated, SourceID: "core", Name: "item", SourceGeneration: 1, SnapshotPresent: true}
		if err := store.UpsertItem(ctx, database.Pool, item); err != nil {
			b.Fatal(err)
		}
	}
	resolver, err := NewSQLResourceResolver(database.Pool, DefaultResolverLimits())
	if err != nil {
		b.Fatal(err)
	}
	statement := Statement{Sid: "Select", Effect: EffectAllow, Actions: []string{"catalog.items.read"}, ResourceSelector: &ResourceSelector{ResourceType: "catalog_item", Source: "curated", SourceID: "core"}}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		resolved, err := resolver.ResolveIdentitySelection(ctx, "org:acme", statement)
		if err != nil {
			b.Fatal(err)
		}
		if len(resolved.Attestations) != 128 {
			b.Fatalf("matched %d resources, want 128", len(resolved.Attestations))
		}
	}
}
