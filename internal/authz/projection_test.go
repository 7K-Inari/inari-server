package authz

import (
	"slices"
	"testing"
)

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

func TestCanonicalTuplesSortsAndDeduplicates(t *testing.T) {
	a := Tuple{User: "user:a", Relation: RelationMember, Object: "team:z"}
	b := Tuple{User: "user:a", Relation: RelationMember, Object: "team:a"}
	got := CanonicalTuples([]Tuple{a, b, a})
	if len(got) != 2 || got[0] != b || got[1] != a {
		t.Fatalf("canonical tuples = %+v", got)
	}
}
