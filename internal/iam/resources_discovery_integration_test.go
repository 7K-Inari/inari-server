//go:build integration

package iam

import (
	"context"
	"testing"

	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
)

func TestSQLResourceResolverLiveDiscoveryOwnershipAndSelectors(t *testing.T) {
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
		if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES($1,$1,$1,$2)`, org, "kc-"+org); err != nil {
			t.Fatal(err)
		}
	}
	for _, cluster := range []struct{ id, org, state string }{
		{"cluster-a", "org:acme", "active"},
		{"cluster-b", "org:other", "active"},
		{"cluster-c", "org:acme", "revoked"},
	} {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO clusters(id,org_id,name,state) VALUES($1,$2,$1,$3)`, cluster.id, cluster.org, cluster.state); err != nil {
			t.Fatal(err)
		}
		if _, err := database.Pool.Exec(ctx, `INSERT INTO capabilities(cluster_id,kind,name,"group",version,management_mode) VALUES($1,'crd','Widget','example.io','v1','observe-only')`, cluster.id); err != nil {
			t.Fatal(err)
		}
	}
	resolver, err := NewSQLResourceResolver(database.Pool, ResolverLimits{MaxMatches: 16, MaxCandidates: 32, MaxWork: 128})
	if err != nil {
		t.Fatal(err)
	}
	irn, err := NewIRN("org:acme", "catalog_item", "discovered/cluster-a/crd/Widget.example.io")
	if err != nil {
		t.Fatal(err)
	}
	exact, err := resolver.ResolveIdentitySelection(ctx, "org:acme", Statement{Sid: "Read", Effect: EffectAllow, Actions: []string{"catalog.items.read"}, Resources: []string{irn.String()}})
	if err != nil {
		t.Fatal(err)
	}
	if len(exact.Attestations) != 1 || exact.Attestations[0].Ownership != OwnershipOrganization || exact.Attestations[0].ClusterID != "cluster-a" {
		t.Fatalf("discovered attestation = %+v, want org:acme/cluster-a ownership", exact.Attestations)
	}

	selected, err := resolver.ResolveIdentitySelection(ctx, "org:acme", Statement{
		Sid: "Discover", Effect: EffectAllow, Actions: []string{"catalog.items.read"},
		ResourceSelector: &ResourceSelector{ResourceType: "catalog_item", Source: "discovered", ClusterID: "cluster-a", CapabilityRef: &CapabilitySelector{APIGroup: "example.io", Kind: "Widget", Version: "v1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(selected.Attestations) != 1 || selected.Attestations[0].Resource.ResourceID != "discovered/cluster-a/crd/Widget.example.io" {
		t.Fatalf("typed discovery selection = %+v", selected.Attestations)
	}

	publication, err := resolver.ResolvePublicationSelection(ctx, "org:acme", ResourcePolicyStatement{Sid: "Publish", Effect: EffectAllow, Action: "catalog.items.publish", Resources: []string{NewWholeTypeIRN("org:acme", "catalog_item")}})
	if err != nil {
		t.Fatal(err)
	}
	if len(publication.Attestations) != 1 {
		t.Fatalf("whole-type discovery publication = %+v, want only exact same-org usable-cluster capability", publication.Attestations)
	}

	clustered, err := resolver.ResolvePublicationSelection(ctx, "org:acme", ResourcePolicyStatement{Sid: "PublishCluster", Effect: EffectAllow, Action: "catalog.items.publish", Resources: []string{NewWholeTypeIRN("org:acme", "catalog_item")}, ClusterIDs: []string{"cluster-a"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(clustered.Clusters) != 1 || clustered.Clusters[0].Resource.ResourceID != "cluster-a" || clustered.Clusters[0].Parent == nil || clustered.Clusters[0].Parent.ID != "acme" {
		t.Fatalf("publication cluster attestations = %+v, want exact cluster-a with organization parent", clustered.Clusters)
	}

	otherIRN, err := NewIRN("org:acme", "catalog_item", "discovered/cluster-b/crd/Widget.example.io")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.ResolveIdentitySelection(ctx, "org:acme", Statement{Sid: "Read", Effect: EffectAllow, Actions: []string{"catalog.items.read"}, Resources: []string{otherIRN.String()}}); err == nil {
		t.Fatal("other-org discovered capability was visible")
	}
}

func TestSQLResourceResolverLoadsOnlyActiveCanonicalSubjects(t *testing.T) {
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
	if _, err := database.Pool.Exec(ctx, `INSERT INTO users(id) VALUES('user-active'),('user-removed'),('user-other')`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organization_members(org_id,user_id,removed_at) VALUES('org:acme','user-active',NULL),('org:acme','user-removed',now()),('org:other','user-other',NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO roles(org_id,name,display_name) VALUES('org:acme','role','Role'),('org:other','role','Role')`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO teams(id,org_id,name,role_id,keycloak_group_path,deleted_at)
		SELECT '11111111-1111-1111-1111-111111111111','org:acme','developers',id,'tenant-acme/developers',NULL FROM roles WHERE org_id='org:acme'`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO teams(id,org_id,name,role_id,keycloak_group_path,deleted_at)
		SELECT '22222222-2222-2222-2222-222222222222','org:acme','deleted',id,'tenant-acme/deleted',now() FROM roles WHERE org_id='org:acme'`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO teams(id,org_id,name,role_id,keycloak_group_path,deleted_at)
		SELECT '33333333-3333-3333-3333-333333333333','org:other','developers',id,'tenant-other/developers',NULL FROM roles WHERE org_id='org:other'`); err != nil {
		t.Fatal(err)
	}
	resolver, err := NewSQLResourceResolver(database.Pool, ResolverLimits{MaxMatches: 16, MaxCandidates: 32, MaxWork: 128})
	if err != nil {
		t.Fatal(err)
	}
	subjects, err := resolver.LoadSubjectSnapshot(ctx, "org:acme")
	if err != nil {
		t.Fatal(err)
	}
	if len(subjects.Users) != 1 {
		t.Fatalf("active users = %+v, want only user-active", subjects.Users)
	}
	if _, ok := subjects.Users["user-active"]; !ok {
		t.Fatalf("active users = %+v", subjects.Users)
	}
	if len(subjects.Teams) != 1 || subjects.Teams["developers"] != "11111111-1111-1111-1111-111111111111" {
		t.Fatalf("active teams = %+v, want developers stable UUID only", subjects.Teams)
	}
}
