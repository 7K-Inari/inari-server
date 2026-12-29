//go:build integration

package iam

import (
	"context"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/catalog"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/7K-Inari/inari-server/internal/types"
)

func TestSQLResourceResolverCatalogOwnershipLifecycleAndBounds(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	for _, org := range []string{"org:acme", "org:other"} {
		slug := strings.TrimPrefix(org, "org:")
		if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES($1,$2,$3,$4)`, org, slug, slug, "kc-"+slug); err != nil {
			t.Fatal(err)
		}
	}
	items := []*types.CatalogItem{
		{ID: "platform:keycloak", Source: types.CatalogSourceCurated, SourceID: "core", Name: "keycloak", Category: "identity", TrustTier: "reviewed", SourceGeneration: 7, SnapshotPresent: true},
		{ID: "core/database", Source: types.CatalogSourceCurated, SourceID: "core", Name: "database", Category: "database", SourceGeneration: 7, SnapshotPresent: true},
		{ID: "component:acme--payments", Source: types.CatalogSourcePlatform, Name: "payments", OrgID: "org:acme", SourceGeneration: 2, SnapshotPresent: true},
		{ID: "component:other--secret", Source: types.CatalogSourcePlatform, Name: "secret", OrgID: "org:other", SourceGeneration: 2, SnapshotPresent: true},
		{ID: "template:go-service", Source: types.CatalogSourceTemplate, SourceID: "templates", Name: "go-service", SourceGeneration: 3, SnapshotPresent: true},
		{ID: "core/absent", Source: types.CatalogSourceCurated, SourceID: "core", Name: "absent", SourceGeneration: 7, SnapshotPresent: false},
	}
	store := catalog.NewStore()
	for _, item := range items {
		if err := store.UpsertItem(ctx, database.Pool, item); err != nil {
			t.Fatal(err)
		}
	}
	resolver, err := NewSQLResourceResolver(database.Pool, ResolverLimits{MaxMatches: 16, MaxCandidates: 32, MaxWork: 128})
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name          string
		kind          string
		id            string
		action        string
		wantOwnership ResourceOwnership
	}{
		{name: "canonical global catalog ID", kind: "catalog_item", id: "platform/keycloak", action: "catalog.items.read", wantOwnership: OwnershipPlatform},
		{name: "organization owned catalog item", kind: "catalog_item", id: "component/acme--payments", action: "catalog.items.read", wantOwnership: OwnershipOrganization},
		{name: "template kind", kind: "template", id: "template/go-service", action: "templates.templates.read", wantOwnership: OwnershipPlatform},
	} {
		t.Run(test.name, func(t *testing.T) {
			irn, err := NewIRN("org:acme", test.kind, test.id)
			if err != nil {
				t.Fatal(err)
			}
			resolved, err := resolver.ResolveIdentitySelection(ctx, "org:acme", Statement{Sid: "Read", Effect: EffectAllow, Actions: []string{test.action}, Resources: []string{irn.String()}})
			if err != nil {
				t.Fatal(err)
			}
			if len(resolved.Attestations) != 1 || resolved.Attestations[0].Ownership != test.wantOwnership {
				t.Fatalf("attestations = %+v, want one %s resource", resolved.Attestations, test.wantOwnership)
			}
			if resolved.Attestations[0].Resource.ResourceID != test.id || resolved.Resolution.SelectionHash == "" {
				t.Fatalf("resolution = %+v", resolved)
			}
		})
	}

	for _, test := range []struct {
		name   string
		kind   string
		id     string
		action string
	}{
		{name: "other org is invisible", kind: "catalog_item", id: "component/other--secret", action: "catalog.items.read"},
		{name: "snapshot absent is inactive", kind: "catalog_item", id: "core/absent", action: "catalog.items.read"},
		{name: "template is not catalog kind", kind: "catalog_item", id: "template/go-service", action: "catalog.items.read"},
	} {
		t.Run(test.name, func(t *testing.T) {
			irn, err := NewIRN("org:acme", test.kind, test.id)
			if err != nil {
				t.Fatal(err)
			}
			_, err = resolver.ResolveIdentitySelection(ctx, "org:acme", Statement{Sid: "Read", Effect: EffectAllow, Actions: []string{test.action}, Resources: []string{irn.String()}})
			if err == nil {
				t.Fatal("exact resolution unexpectedly succeeded")
			}
		})
	}

	selected, err := resolver.ResolveIdentitySelection(ctx, "org:acme", Statement{
		Sid: "Curated", Effect: EffectAllow, Actions: []string{"catalog.items.read"},
		ResourceSelector: &ResourceSelector{ResourceType: "catalog_item", Source: "curated", SourceID: "core"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(selected.Attestations) != 2 {
		t.Fatalf("curated selector matched %d resources, want 2: %+v", len(selected.Attestations), selected.Attestations)
	}

	publication, err := resolver.ResolvePublicationSelection(ctx, "org:acme", ResourcePolicyStatement{
		Sid: "Publish", Effect: EffectAllow, Action: "catalog.items.publish", Resources: []string{NewWholeTypeIRN("org:acme", "catalog_item")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(publication.Attestations) != 3 {
		t.Fatalf("whole-type publication matched %d resources, want two global curated and one org-owned: %+v", len(publication.Attestations), publication.Attestations)
	}

	limited, err := NewSQLResourceResolver(database.Pool, ResolverLimits{MaxMatches: 1, MaxCandidates: 8, MaxWork: 16})
	if err != nil {
		t.Fatal(err)
	}
	_, err = limited.ResolveIdentitySelection(ctx, "org:acme", Statement{
		Sid: "TooMany", Effect: EffectAllow, Actions: []string{"catalog.items.read"},
		ResourceSelector: &ResourceSelector{ResourceType: "catalog_item", Source: "curated"},
	})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "limit") {
		t.Fatalf("selector overflow error = %v, want scale limit", err)
	}
}
