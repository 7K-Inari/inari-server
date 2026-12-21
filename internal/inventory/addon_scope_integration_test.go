//go:build integration

package inventory

import (
	"testing"

	"github.com/7K-Inari/inari-server/internal/types"
)

func TestAddonScopePersistenceAndDiscovery(t *testing.T) {
	database, ctx := setupStoreTest(t)
	seedOrg(t, database, ctx, "org:1", "acme")
	clusterID := seedCluster(t, database, ctx, "org:1", "cluster")
	store := NewStore()

	discovered := &types.ClusterAddon{
		OrgID: "org:1", ClusterID: clusterID, CatalogItem: "platform:cert-manager",
		State: types.AddonStateDiscovered, DeployMode: types.AddonDeployModeApplication,
		Source: types.SourceDescriptor{Kind: types.SourceKindHelm},
	}
	if err := store.UpsertDiscoveredAddon(ctx, database.Pool, discovered); err != nil {
		t.Fatalf("upsert discovered cluster addon: %v", err)
	}
	if discovered.Scope != types.AddonScopeCluster {
		t.Fatalf("discovered scope = %q, want cluster", discovered.Scope)
	}

	fleet := &types.ClusterAddon{
		OrgID: "org:1", ClusterID: "*", CatalogItem: "platform:external-secrets",
		DeployMode: types.AddonDeployModeApplicationSet,
		Source:     types.SourceDescriptor{Kind: types.SourceKindHelm},
	}
	if err := store.UpsertClusterAddon(ctx, database.Pool, fleet); err != nil {
		t.Fatalf("upsert fleet addon: %v", err)
	}
	if fleet.Scope != types.AddonScopeFleet {
		t.Fatalf("fleet scope = %q, want fleet", fleet.Scope)
	}
	var nullableCluster *string
	if err := database.Pool.QueryRow(ctx, "SELECT cluster_id FROM cluster_addons WHERE id=$1", fleet.ID).Scan(&nullableCluster); err != nil {
		t.Fatal(err)
	}
	if nullableCluster != nil {
		t.Fatalf("fleet cluster_id = %q, want SQL NULL", *nullableCluster)
	}
	got, err := store.GetClusterAddon(ctx, database.Pool, "org:1", "*", fleet.CatalogItem)
	if err != nil {
		t.Fatal(err)
	}
	if !got.IsFleet() || got.ClusterID != "*" {
		t.Fatalf("fleet projection = %+v", got)
	}
}
