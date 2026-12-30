//go:build integration

package iam

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/7K-Inari/inari-server/internal/types"
)

// upsertCatalogItemFixture mirrors catalog.Store.UpsertItem's ownership and
// lifecycle mapping without introducing a catalog -> orgauth -> tenancy test
// import cycle. It is test-only; production resolver/store code is unchanged.
func upsertCatalogItemFixture(ctx context.Context, q db.Querier, item *types.CatalogItem) error {
	var capabilityRef any
	if item.CapabilityRef != nil {
		raw, err := json.Marshal(item.CapabilityRef)
		if err != nil {
			return err
		}
		capabilityRef = raw
	}
	var orgID any
	if item.OrgID != "" {
		orgID = item.OrgID
	}
	policy := item.ApprovalPolicy
	if policy == "" {
		policy = types.ApprovalPolicyAuto
	}
	_, err := q.Exec(ctx, `INSERT INTO catalog_items
		(id,org_id,source,source_id,trust_tier,unsigned,name,display_name,description,category,capability_ref,oci_ref,approval_policy,source_fingerprint,source_generation,snapshot_present)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
		item.ID, orgID, item.Source, item.SourceID, item.TrustTier, item.Unsigned, item.Name, item.DisplayName, item.Description, item.Category,
		capabilityRef, item.OCIRef, policy, item.SourceFingerprint, item.SourceGeneration, item.SnapshotPresent || item.SourceID == "")
	return err
}

func TestSQLResourceResolverRejectsAmbiguousInventory(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES('org:acme','acme','Acme','kc-acme')`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO clusters(id,org_id,name,state) VALUES('cluster-a','org:acme','cluster-a','active')`); err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"v1", "v2"} {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO capabilities(cluster_id,kind,name,"group",version,management_mode) VALUES('cluster-a','crd','Widget','example.io',$1,'observe-only')`, version); err != nil {
			t.Fatal(err)
		}
	}
	for _, item := range []*types.CatalogItem{
		{ID: "core/widget", Source: types.CatalogSourceCurated, Name: "first", SnapshotPresent: true},
		{ID: "core:widget", Source: types.CatalogSourceCurated, Name: "second", SnapshotPresent: true},
		{ID: "discovered:bad", Source: types.CatalogSourceDiscovered, Name: "bad", SnapshotPresent: true},
	} {
		if err := upsertCatalogItemFixture(ctx, database.Pool, item); err != nil {
			t.Fatal(err)
		}
	}
	resolver, err := NewSQLResourceResolver(database.Pool, DefaultResolverLimits())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"core/widget", "discovered/cluster-a/crd/Widget.example.io", "discovered/bad"} {
		irn, err := NewIRN("org:acme", "catalog_item", id)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := resolver.ResolveIdentitySelection(ctx, "org:acme", Statement{Sid: "Read", Effect: EffectAllow, Actions: []string{"catalog.items.read"}, Resources: []string{irn.String()}}); err == nil {
			t.Errorf("ambiguous or malformed resource %s was resolved", id)
		}
	}

	if _, err := database.Pool.Exec(ctx, `DELETE FROM catalog_items WHERE id='discovered:bad'`); err != nil {
		t.Fatal(err)
	}
	versioned, err := resolver.ResolveIdentitySelection(ctx, "org:acme", Statement{
		Sid: "Versioned", Effect: EffectAllow, Actions: []string{"catalog.items.read"},
		ResourceSelector: &ResourceSelector{ResourceType: "catalog_item", Source: "discovered", CapabilityRef: &CapabilitySelector{APIGroup: "example.io", Kind: "Widget", Version: "v1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(versioned.Attestations) != 1 || versioned.Attestations[0].CapabilityRef.Version != "v1" {
		t.Fatalf("versioned selection = %+v, want only v1", versioned.Attestations)
	}
}

func TestSQLResourceResolverRejectsInvalidLimits(t *testing.T) {
	if _, err := NewSQLResourceResolver(nil, DefaultResolverLimits()); err == nil {
		t.Fatal("nil querier was accepted")
	}
}
