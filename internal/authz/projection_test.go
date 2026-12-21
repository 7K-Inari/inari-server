package authz

import (
	"slices"
	"testing"

	"github.com/7K-Inari/inari-server/internal/types"
)

func TestRolePermissionTuples(t *testing.T) {
	got, err := RolePermissionTuples("org:acme", "team-1", []string{PermTenantRead, PermCatalogManage, PermTenantRead})
	if err != nil {
		t.Fatal(err)
	}
	want := []Tuple{
		{User: "team:team-1#member", Relation: RelationTenantRead, Object: "organization:acme"},
		{User: "team:team-1#member", Relation: RelationCatalogManage, Object: "organization:acme"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("tuples = %+v, want %+v", got, want)
	}
	if _, err := RolePermissionTuples("org:acme", "team-1", []string{"retired.permission"}); err == nil {
		t.Fatal("unknown permission must fail rather than silently shrinking the projection")
	}
}

func TestMembershipAndPlatformAdminTuples(t *testing.T) {
	member, err := MembershipTuple("kc-user", "team-1")
	if err != nil {
		t.Fatal(err)
	}
	if member != (Tuple{User: "user:kc-user", Relation: RelationMember, Object: "team:team-1"}) {
		t.Fatalf("membership = %+v", member)
	}
	if _, err := MembershipTuple("", "team-1"); err == nil {
		t.Fatal("empty Keycloak user ID must fail")
	}
	admins, err := PlatformAdminTuples([]string{"admin-2", "admin-1", "admin-2"})
	if err != nil {
		t.Fatal(err)
	}
	want := []Tuple{
		{User: "user:admin-1", Relation: RelationOrgCreator, Object: ObjectPlatform},
		{User: "user:admin-2", Relation: RelationOrgCreator, Object: ObjectPlatform},
	}
	if !slices.Equal(admins, want) {
		t.Fatalf("admins = %+v, want %+v", admins, want)
	}
}

func TestParentTupleAllObjectTypes(t *testing.T) {
	tests := []struct {
		objectType string
		objectID   string
		parent     string
		want       Tuple
	}{
		{TypeCluster, "cluster:c1", OrgObject("org:o"), Tuple{User: "organization:o", Relation: RelationParent, Object: "cluster:c1"}},
		{TypeCatalogItem, "component:acme--web", OrgObject("org:o"), Tuple{User: "organization:o", Relation: RelationParent, Object: "catalog_item:component/acme--web"}},
		{TypeResourceInstance, "i1", ClusterObject("cluster:c1"), Tuple{User: "cluster:c1", Relation: RelationParent, Object: "resource_instance:i1"}},
		{TypeCloudAccount, "cloudaccount:a1", OrgObject("org:o"), Tuple{User: "organization:o", Relation: RelationParent, Object: "cloud_account:a1"}},
		{TypePolicyPack, "policypack:p1", OrgObject("org:o"), Tuple{User: "organization:o", Relation: RelationParent, Object: "policy_pack:p1"}},
		{TypeClusterSet, "clusterset:s1", OrgObject("org:o"), Tuple{User: "organization:o", Relation: RelationParent, Object: "cluster_set:s1"}},
		{TypeTenantZone, "zone:z1", OrgObject("org:o"), Tuple{User: "organization:o", Relation: RelationParent, Object: "tenant_zone:z1"}},
		{TypeExtension, "extension:e1", OrgObject("org:o"), Tuple{User: "organization:o", Relation: RelationParent, Object: "extension:e1"}},
		{TypeRollout, "rollout:r1", OrgObject("org:o"), Tuple{User: "organization:o", Relation: RelationParent, Object: "rollout:r1"}},
		{TypeDriftEvent, "drift:d1", OrgObject("org:o"), Tuple{User: "organization:o", Relation: RelationParent, Object: "drift_event:d1"}},
		{TypeResourceTarget, "resource_target:t1", OrgObject("org:o"), Tuple{User: "organization:o", Relation: RelationParent, Object: "resource_target:t1"}},
	}
	for _, tc := range tests {
		t.Run(tc.objectType, func(t *testing.T) {
			got, err := ParentTuple(tc.objectType, tc.objectID, tc.parent)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("tuple = %+v, want %+v", got, tc.want)
			}
		})
	}
	if _, err := ParentTuple("bogus", "x", OrgObject("org:o")); err == nil {
		t.Fatal("unknown object type must fail")
	}
}

func TestResourceTargetTuples(t *testing.T) {
	grants := []types.ResourceTargetGrant{
		{TargetID: "rt1", TeamID: "team-view", Relation: "view"},
		{TargetID: "rt1", TeamID: "team-use", Relation: "use"},
		{TargetID: "rt1", TeamID: "team-provision", Relation: "provision"},
	}
	got, err := ResourceTargetTuples("org:o", "rt1", grants)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("tuples = %+v, want parent plus three grants", got)
	}
	for i, relation := range []string{RelationViewGrant, RelationUseGrant, RelationProvisionGrant} {
		if got[i+1].Relation != relation {
			t.Errorf("grant %d relation = %q, want %q", i, got[i+1].Relation, relation)
		}
	}
	grants[0].Relation = "administer"
	if _, err := ResourceTargetTuples("org:o", "rt1", grants); err == nil {
		t.Fatal("invalid grant relation must fail")
	}
}

func TestManagedRelationsCoverModelV1ExceptBreakGlass(t *testing.T) {
	managed := make(map[ObjectRelation]bool)
	for _, relation := range ManagedRelations() {
		managed[relation] = true
	}
	for _, definition := range ModelV1().TypeDefinitions {
		if definition.Metadata == nil || definition.Metadata.Relations == nil {
			continue
		}
		for relation, metadata := range *definition.Metadata.Relations {
			if metadata.DirectlyRelatedUserTypes == nil || len(*metadata.DirectlyRelatedUserTypes) == 0 {
				continue
			}
			key := ObjectRelation{Object: definition.Type, Relation: relation}
			if definition.Type == TypePlatform && relation == RelationSuperuser {
				if managed[key] {
					t.Errorf("break-glass relation %+v must not be managed", key)
				}
				continue
			}
			if !managed[key] {
				t.Errorf("writable ModelV1 relation %+v is not rebuilt", key)
			}
		}
	}
}

func TestCanonicalTuplesSortsAndDeduplicates(t *testing.T) {
	a := Tuple{User: "user:a", Relation: RelationMember, Object: "team:z"}
	b := Tuple{User: "user:a", Relation: RelationMember, Object: "team:a"}
	got := CanonicalTuples([]Tuple{a, b, a})
	if len(got) != 2 || got[0] != b || got[1] != a {
		t.Fatalf("canonical tuples = %+v", got)
	}
}
