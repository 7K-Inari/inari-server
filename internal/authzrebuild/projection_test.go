package authzrebuild

import (
	"slices"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func TestBuildProjectionIncludesActiveEmptyOrganizations(t *testing.T) {
	projection, err := BuildProjection(Snapshot{Organizations: []Organization{
		{ID: "org:empty-b", Status: "active"},
		{ID: "org:empty-a", Status: "active"},
		{ID: "org:deleting", Status: "deleting"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(projection.ActiveOrganizations, []string{"org:empty-a", "org:empty-b"}) {
		t.Fatalf("active organizations = %v", projection.ActiveOrganizations)
	}
	if len(projection.Tuples) != 0 {
		t.Fatalf("empty organizations produced tuples: %+v", projection.Tuples)
	}
}

func TestBuildProjectionAllParentEdges(t *testing.T) {
	snapshot := Snapshot{
		Organizations: []Organization{{ID: "org:o", Status: "active"}},
		Parents: []ParentRef{
			{ObjectType: authz.TypeCluster, ObjectID: "cluster:c1", OrgID: "org:o", State: "active"},
			{ObjectType: authz.TypeCatalogItem, ObjectID: "component:acme--web", Owners: []string{"org:o"}},
			{ObjectType: authz.TypeResourceInstance, ObjectID: "i1", OrgID: "org:o", ParentID: "cluster:c1"},
			{ObjectType: authz.TypeCloudAccount, ObjectID: "cloudaccount:a1", OrgID: "org:o"},
			{ObjectType: authz.TypePolicyPack, ObjectID: "policypack:p1", OrgID: "org:o"},
			{ObjectType: authz.TypeClusterSet, ObjectID: "clusterset:s1", OrgID: "org:o"},
			{ObjectType: authz.TypeTenantZone, ObjectID: "zone:z1", OrgID: "org:o", State: "active"},
			{ObjectType: authz.TypeExtension, ObjectID: "extension:e1", OrgID: "org:o"},
			{ObjectType: authz.TypeRollout, ObjectID: "rollout:r1", OrgID: "org:o"},
			{ObjectType: authz.TypeDriftEvent, ObjectID: "drift:d1", OrgID: "org:o", State: "resolved"},
			{ObjectType: authz.TypeResourceTarget, ObjectID: "rt1", OrgID: "org:o"},
		},
	}
	projection, err := BuildProjection(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if len(projection.Tuples) != len(snapshot.Parents) {
		t.Fatalf("tuples = %d, want %d: %+v", len(projection.Tuples), len(snapshot.Parents), projection.Tuples)
	}
	for _, parent := range snapshot.Parents {
		orgID := parent.OrgID
		if parent.ObjectType == authz.TypeCatalogItem {
			orgID = parent.Owners[0]
		}
		parentObject := authz.OrgObject(orgID)
		if parent.ObjectType == authz.TypeResourceInstance {
			parentObject = authz.ClusterObject(parent.ParentID)
		}
		want, err := authz.ParentTuple(parent.ObjectType, parent.ObjectID, parentObject)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(projection.Tuples, want) {
			t.Errorf("missing parent tuple %+v", want)
		}
	}
}

func TestBuildProjectionExcludesDeletingDeletedAndDeletedTeams(t *testing.T) {
	projection, err := BuildProjection(Snapshot{
		Organizations: []Organization{{ID: "org:active", Status: "active"}, {ID: "org:deleting", Status: "deleting"}, {ID: "org:deleted", Status: "deleted"}},
		Teams: []authz.TeamGroupRef{
			{OrgID: "org:deleting", TeamID: "deleting-team", Permissions: []string{authz.PermTenantAdmin}},
			{OrgID: "org:deleted", TeamID: "deleted-team", Permissions: []string{authz.PermTenantAdmin}},
		},
		Parents: []ParentRef{{ObjectType: authz.TypeCluster, ObjectID: "deleted-cluster", OrgID: "org:deleted"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(projection.Tuples) != 0 {
		t.Fatalf("inactive state produced tuples: %+v", projection.Tuples)
	}
}

func TestBuildProjectionResourceTargetGrantMatrix(t *testing.T) {
	snapshot := Snapshot{
		Organizations: []Organization{{ID: "org:o", Status: "active"}},
		Teams: []authz.TeamGroupRef{
			{OrgID: "org:o", TeamID: "view"},
			{OrgID: "org:o", TeamID: "use"},
			{OrgID: "org:o", TeamID: "provision"},
		},
		Parents: []ParentRef{{ObjectType: authz.TypeResourceTarget, ObjectID: "rt1", OrgID: "org:o"}},
		TargetGrants: []TargetGrant{
			{OrgID: "org:o", TargetID: "rt1", TeamID: "view", Relation: "view"},
			{OrgID: "org:o", TargetID: "rt1", TeamID: "use", Relation: "use"},
			{OrgID: "org:o", TargetID: "rt1", TeamID: "provision", Relation: "provision"},
		},
	}
	projection, err := BuildProjection(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if len(projection.Tuples) != 4 {
		t.Fatalf("tuples = %+v, want parent and three grants", projection.Tuples)
	}
	snapshot.TargetGrants[0].Relation = "administer"
	if _, err := BuildProjection(snapshot); err == nil {
		t.Fatal("invalid grant relation must fail")
	}
}

func TestBuildProjectionRejectsCrossTenantFactsAndCatalogOwnerDrift(t *testing.T) {
	base := Snapshot{
		Organizations: []Organization{{ID: "org:a", Status: "active"}, {ID: "org:b", Status: "active"}},
		Teams:         []authz.TeamGroupRef{{OrgID: "org:a", TeamID: "team-a"}},
		Parents: []ParentRef{
			{ObjectType: authz.TypeResourceTarget, ObjectID: "rt1", OrgID: "org:a"},
			{ObjectType: authz.TypeCluster, ObjectID: "cluster:b", OrgID: "org:b"},
			{ObjectType: authz.TypeResourceInstance, ObjectID: "i1", OrgID: "org:a", ParentID: "cluster:b"},
		},
	}
	if _, err := BuildProjection(base); err == nil {
		t.Fatal("cross-tenant instance/cluster edge must fail")
	}
	base.Parents = []ParentRef{{ObjectType: authz.TypeCatalogItem, ObjectID: "component:acme--web", Owners: []string{"org:a", "org:b"}}}
	if _, err := BuildProjection(base); err == nil {
		t.Fatal("conflicting catalog owners must fail")
	}
	base.Parents[0].Owners = nil
	if _, err := BuildProjection(base); err == nil {
		t.Fatal("missing component owner must fail")
	}
}

func TestBuildProjectionLifecycleAndValidation(t *testing.T) {
	snapshot := Snapshot{
		Organizations:  []Organization{{ID: "org:o", Status: "active"}},
		Teams:          []authz.TeamGroupRef{{OrgID: "org:o", TeamID: "t1", Permissions: []string{authz.PermTenantRead}}},
		Memberships:    []TeamMembership{{TeamID: "t1", UserID: "u1"}, {TeamID: "t1", UserID: "u1"}},
		PlatformAdmins: []string{"root", "root"},
		Parents: []ParentRef{
			{ObjectType: authz.TypeCluster, ObjectID: "revoked", OrgID: "org:o", State: "revoked"},
			{ObjectType: authz.TypeCluster, ObjectID: "decommissioned", OrgID: "org:o", State: "decommissioned"},
			{ObjectType: authz.TypeTenantZone, ObjectID: "closed", OrgID: "org:o", State: "closed"},
		},
	}
	projection, err := BuildProjection(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if len(projection.Tuples) != 3 {
		t.Fatalf("tuples = %+v, want role, one membership and one platform admin", projection.Tuples)
	}
	snapshot.Teams[0].Permissions = []string{"retired.permission"}
	if _, err := BuildProjection(snapshot); err == nil {
		t.Fatal("unknown permission must fail")
	}
}

func TestProjectionFingerprintIsStableAndSensitive(t *testing.T) {
	snapshot := Snapshot{Organizations: []Organization{{ID: "org:o", Status: "active"}}}
	first, err := BuildProjection(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	second, err := BuildProjection(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if first.Fingerprint() == "" || first.Fingerprint() != second.Fingerprint() {
		t.Fatal("identical projections must have one non-empty fingerprint")
	}
	second.ActiveOrganizations = append(second.ActiveOrganizations, "org:other")
	if first.Fingerprint() == second.Fingerprint() {
		t.Fatal("changed scope must change fingerprint")
	}
}
