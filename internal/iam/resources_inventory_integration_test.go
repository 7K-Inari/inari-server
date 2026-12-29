//go:build integration

package iam

import (
	"context"
	"testing"

	"github.com/7K-Inari/inari-server/internal/catalog"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/7K-Inari/inari-server/internal/types"
)

func TestSQLResourceResolverInventoryKindsAndTypedSelectors(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES('org:acme','acme','Acme','kc-acme'),('org:other','other','Other','kc-other')`); err != nil {
		t.Fatal(err)
	}
	for _, cluster := range []struct{ id, org, state string }{{"cluster-a", "org:acme", "active"}, {"cluster-b", "org:other", "active"}, {"cluster-c", "org:acme", "revoked"}} {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO clusters(id,org_id,name,state,capability_checksum) VALUES($1,$2,$1,$3,'generation-1')`, cluster.id, cluster.org, cluster.state); err != nil {
			t.Fatal(err)
		}
	}
	item := &types.CatalogItem{ID: "core/widget", Source: types.CatalogSourceCurated, Name: "widget", CapabilityRef: &types.CapabilityRef{Kind: types.CapabilityKindCRD, Group: "example.io", Name: "Widget"}, SnapshotPresent: true}
	if err := catalog.NewStore().UpsertItem(ctx, database.Pool, item); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO resource_instances(id,org_id,cluster_id,catalog_item_id,version,spec,state,generation) VALUES
		('instance-a','org:acme','cluster-a','core/widget','v1','{}','running',3),
		('instance-deleting','org:acme','cluster-a','core/widget','v1','{}','deleting',4),
		('instance-other','org:other','cluster-b','core/widget','v1','{}','running',3)`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO resource_targets(id,org_id,name,resource_kind,resource_id,capability,revision) VALUES
		('target-a','org:acme','target','cluster','cluster-a','deploy',4),
		('target-other','org:other','target','cluster','cluster-b','deploy',4)`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO cluster_addons(id,org_id,cluster_id,catalog_item,state,source) VALUES
		('addon-a','org:acme','cluster-a','core/widget','managed','{}'),
		('addon-other','org:other','cluster-b','core/widget','managed','{}')`); err != nil {
		t.Fatal(err)
	}
	resolver, err := NewSQLResourceResolver(database.Pool, DefaultResolverLimits())
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name       string
		kind       string
		id         string
		action     string
		wantParent string
	}{
		{name: "cluster", kind: "cluster", id: "cluster-a", action: "clusters.clusters.read", wantParent: "organization"},
		{name: "resource instance", kind: "resource_instance", id: "instance-a", action: "resource_instances.read", wantParent: "cluster"},
		{name: "resource target", kind: "resource_target", id: "target-a", action: "resource_targets.read", wantParent: "organization"},
		{name: "addon", kind: "addon", id: "addon-a", action: "addons.addons.read", wantParent: "organization"},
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
			if len(resolved.Attestations) != 1 || resolved.Attestations[0].Parent == nil || resolved.Attestations[0].Parent.Kind != test.wantParent || resolved.Attestations[0].Resource.SourceGeneration == "" {
				t.Fatalf("inventory attestation = %+v, want %s parent and generation", resolved.Attestations, test.wantParent)
			}
		})
	}

	for _, test := range []struct{ kind, id, action string }{
		{"cluster", "cluster-b", "clusters.clusters.read"},
		{"cluster", "cluster-c", "clusters.clusters.read"},
		{"resource_instance", "instance-other", "resource_instances.read"},
		{"resource_instance", "instance-deleting", "resource_instances.read"},
		{"resource_target", "target-other", "resource_targets.read"},
		{"addon", "addon-other", "addons.addons.read"},
	} {
		irn, err := NewIRN("org:acme", test.kind, test.id)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := resolver.ResolveIdentitySelection(ctx, "org:acme", Statement{Sid: "Read", Effect: EffectAllow, Actions: []string{test.action}, Resources: []string{irn.String()}}); err == nil {
			t.Errorf("other-org or inactive %s %s resolved", test.kind, test.id)
		}
	}

	for _, test := range []struct {
		name     string
		kind     string
		action   string
		selector *ResourceSelector
		wantID   string
	}{
		{name: "cluster selector", kind: "cluster", action: "clusters.clusters.read", selector: &ResourceSelector{ResourceType: "cluster", ClusterID: "cluster-a"}, wantID: "cluster-a"},
		{name: "instance selector", kind: "resource_instance", action: "resource_instances.read", selector: &ResourceSelector{ResourceType: "resource_instance", ClusterID: "cluster-a", SourceID: "core/widget", CapabilityRef: &CapabilitySelector{APIGroup: "example.io", Kind: "Widget"}}, wantID: "instance-a"},
		{name: "target selector", kind: "resource_target", action: "resource_targets.read", selector: &ResourceSelector{ResourceType: "resource_target", ClusterID: "cluster-a"}, wantID: "target-a"},
		{name: "addon selector", kind: "addon", action: "addons.addons.read", selector: &ResourceSelector{ResourceType: "addon", ClusterID: "cluster-a", SourceID: "core/widget"}, wantID: "addon-a"},
	} {
		t.Run(test.name, func(t *testing.T) {
			resolved, err := resolver.ResolveIdentitySelection(ctx, "org:acme", Statement{Sid: "Select", Effect: EffectAllow, Actions: []string{test.action}, ResourceSelector: test.selector})
			if err != nil {
				t.Fatal(err)
			}
			if len(resolved.Attestations) != 1 || resolved.Attestations[0].Resource.ResourceID != test.wantID {
				t.Fatalf("selection = %+v, want only %s", resolved.Attestations, test.wantID)
			}
		})
	}
}
