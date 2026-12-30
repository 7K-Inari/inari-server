//go:build integration

package catalog

import (
	"context"
	"errors"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/7K-Inari/inari-server/internal/types"
)

func TestSemanticStoredCandidatesAttestOwnershipAndExcludeLegacyDiscovery(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES
		('org:a','a','A','kc-a'),('org:b','b','B','kc-b');
		INSERT INTO clusters(id,org_id,name,state) VALUES
		('cluster:a','org:a','a','active'),('cluster:b','org:b','b','active'),
		('cluster:retired','org:a','retired','decommissioned');
		INSERT INTO catalog_items(id,org_id,source,name,display_name,snapshot_present) VALUES
		('global/shared',NULL,'platform','shared','Shared',TRUE),
		('component:a','org:a','curated','same','A same',TRUE),
		('component:b','org:b','curated','same','B same',TRUE),
		('template/global',NULL,'template','template','Template',TRUE),
		('global/inactive',NULL,'platform','inactive','Inactive',FALSE),
		('discovered:cluster:a:crd/widgets.acme.io',NULL,'discovered','widgets','Widgets',TRUE)`); err != nil {
		t.Fatal(err)
	}
	store := NewStore()
	global, err := store.getSemanticCandidate(ctx, database.Pool, "org:a", "catalog_item", "global/shared")
	if err != nil {
		t.Fatal(err)
	}
	wantGlobal, err := iam.ProjectionResourceRef("org:a", "catalog_item", "global/shared", iam.OwnershipPlatform)
	if err != nil {
		t.Fatal(err)
	}
	if global.Resource != wantGlobal {
		t.Fatalf("NULL org attestation = %+v, want platform ref %+v", global.Resource, wantGlobal)
	}
	owned, err := store.getSemanticCandidate(ctx, database.Pool, "org:a", "catalog_item", "component:a")
	if err != nil {
		t.Fatal(err)
	}
	wantOwned, err := iam.ProjectionResourceRef("org:a", "catalog_item", "component:a", iam.OwnershipOrganization)
	if err != nil {
		t.Fatal(err)
	}
	if owned.Resource != wantOwned {
		t.Fatalf("exact org attestation = %+v, want organization ref %+v", owned.Resource, wantOwned)
	}
	if _, err := store.getSemanticCandidate(ctx, database.Pool, "org:a", "catalog_item", "component:b"); !errors.Is(err, ErrItemNotFound) {
		t.Fatalf("cross-org exact item error = %v, want ErrItemNotFound", err)
	}
	if _, err := store.getSemanticCandidate(ctx, database.Pool, "org:a", "catalog_item", "template/global"); !errors.Is(err, ErrItemNotFound) {
		t.Fatalf("template as catalog_item error = %v, want ErrItemNotFound", err)
	}
	template, err := store.getSemanticCandidate(ctx, database.Pool, "org:a", "template", "template/global")
	if err != nil {
		t.Fatal(err)
	}
	wantTemplate, err := iam.ProjectionResourceRef("org:a", "template", "template/global", iam.OwnershipPlatform)
	if err != nil {
		t.Fatal(err)
	}
	if template.Resource != wantTemplate {
		t.Fatalf("template ref = %+v, want %+v", template.Resource, wantTemplate)
	}

	items, err := store.listSemanticCandidates(ctx, database.Pool, "org:a", "catalog_item", types.CatalogListOptions{}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("stored candidates = %+v, want global and org A only", items)
	}
	for _, candidate := range items {
		if candidate.Item.ID == "component:b" || candidate.Item.ID == "template/global" || candidate.Item.Source == types.CatalogSourceDiscovered {
			t.Fatalf("forbidden stored candidate leaked: %+v", candidate)
		}
	}

	cluster, err := store.semanticClusterRef(ctx, database.Pool, "org:a", "a")
	if err != nil {
		t.Fatal(err)
	}
	wantCluster := authz.ResourceRef{OrgID: "org:a", Kind: "cluster", ID: "a"}
	if cluster != wantCluster {
		t.Fatalf("cluster ref = %+v, want %+v", cluster, wantCluster)
	}
	if _, err := store.semanticClusterRef(ctx, database.Pool, "org:a", "b"); !errors.Is(err, ErrItemNotFound) {
		t.Fatalf("cross-org cluster error = %v, want ErrItemNotFound", err)
	}
	if _, err := store.semanticClusterRef(ctx, database.Pool, "org:a", "retired"); !errors.Is(err, ErrItemNotFound) {
		t.Fatalf("inactive cluster error = %v, want ErrItemNotFound", err)
	}
}
