package iam

import (
	"errors"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func TestProjectionManagedRelationsExcludeComputedAndPlatformFacts(t *testing.T) {
	managed := projectionManagedRelations()
	if !projectionRelationManaged(managed, authz.Tuple{User: "user:a", Relation: "allow_catalog_items_read", Object: "catalog_item:item"}) {
		t.Fatal("identity allow is not managed")
	}
	if !projectionRelationManaged(managed, authz.Tuple{User: "organization:acme", Relation: authz.RelationParent, Object: "catalog_item:item"}) {
		t.Fatal("publication parent is not managed")
	}
	if !projectionRelationManaged(managed, authz.Tuple{User: "user:a", Relation: authz.RelationMember, Object: "team:team-a"}) {
		t.Fatal("team membership is not managed")
	}
	for _, tuple := range []authz.Tuple{
		{User: "user:a", Relation: "catalog_items_read", Object: "catalog_item:item"},
		{User: "user:root", Relation: authz.RelationSuperuser, Object: authz.ObjectPlatform},
		{User: "user:root", Relation: authz.RelationOrgCreator, Object: authz.ObjectPlatform},
		{User: "user:a", Relation: "admin", Object: "organization:acme"},
	} {
		if projectionRelationManaged(managed, tuple) {
			t.Fatalf("computed/legacy/platform tuple must be unmanaged: %+v", tuple)
		}
	}
}

func TestProjectionScopeRequiresCanonicalAttestedMembership(t *testing.T) {
	teamID := "11111111-1111-1111-1111-111111111111"
	scope := projectionScope{
		Objects: map[string]struct{}{"organization:acme": {}, "cluster:cluster-a": {}, "resource_instance:instance-a": {}},
		Teams:   map[string]struct{}{teamID: {}},
	}
	publishable, err := ProjectionResourceRef("org:acme", "catalog_item", "global/item", OwnershipPlatform)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ProjectionResourceRef("org:other", "catalog_item", "global/item", OwnershipPlatform)
	if err != nil {
		t.Fatal(err)
	}
	allowed := []authz.Tuple{
		{User: "user:a", Relation: "allow_organization_read", Object: "organization:acme"},
		{User: "user:a", Relation: "allow_catalog_items_read", Object: mustProjectionObject(t, publishable)},
		{User: "user:a", Relation: authz.RelationMember, Object: "team:" + teamID},
		{User: "team:" + teamID + "#member", Relation: "allow_clusters_clusters_read", Object: "cluster:cluster-a"},
		{User: "organization:acme", Relation: authz.RelationParent, Object: "resource_instance:deleted-but-owned-by-parent"},
		{User: "cluster:cluster-a", Relation: authz.RelationParent, Object: "resource_instance:deleted-instance"},
	}
	for _, tuple := range allowed {
		got, err := tupleScopedToOrganization(scope, tuple, "org:acme")
		if err != nil || !got {
			t.Fatalf("scoped tuple %+v = %t, %v", tuple, got, err)
		}
	}
	denied := []authz.Tuple{
		{User: "user:a", Relation: "allow_catalog_items_read", Object: mustProjectionObject(t, other)},
		{User: "user:a", Relation: authz.RelationMember, Object: "team:22222222-2222-2222-2222-222222222222"},
		{User: "organization:other", Relation: authz.RelationParent, Object: "resource_instance:unknown"},
		{User: "user:a", Relation: "allow_clusters_clusters_read", Object: "cluster:unknown"},
	}
	for _, tuple := range denied {
		got, err := tupleScopedToOrganization(scope, tuple, "org:acme")
		if err != nil || got {
			t.Fatalf("foreign tuple %+v = %t, %v", tuple, got, err)
		}
	}
}

func TestProjectionDiffIsCanonicalAndRetractsBeforeGrant(t *testing.T) {
	desired := []authz.Tuple{{User: "user:a", Relation: "allow_catalog_items_read", Object: "catalog_item:new"}}
	actual := []authz.Tuple{{User: "user:a", Relation: "deny_catalog_items_read", Object: "catalog_item:old"}}
	changes, err := diffProjectionRelationships(desired, actual)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes.Retract) != 1 || changes.Retract[0] != actual[0] || len(changes.Grant) != 1 || changes.Grant[0] != desired[0] {
		t.Fatalf("unexpected diff %+v", changes)
	}
	if _, err := diffProjectionRelationships([]authz.Tuple{{User: "user:a", Relation: "catalog_items_read", Object: "catalog_item:new"}}, nil); !errors.Is(err, ErrInvalidCompilation) {
		t.Fatalf("computed relation accepted: %v", err)
	}
}
