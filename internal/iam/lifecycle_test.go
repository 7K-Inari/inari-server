package iam

import (
	"reflect"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func TestEffectiveAdministratorsUsesMembershipAndDenySemantics(t *testing.T) {
	const orgID = "org:acme"
	organization := authz.ResourceRef{OrgID: orgID, Kind: "organization", ID: "acme"}
	object, err := organization.OpenFGAObject()
	if err != nil {
		t.Fatal(err)
	}
	allow := func(subject, action string) RelationshipProvenance {
		relation, err := authz.CanonicalActionRegistry().IdentityRelation(action, "organization")
		if err != nil {
			t.Fatal(err)
		}
		return RelationshipProvenance{
			Relationship: authz.Tuple{User: subject, Relation: "allow_" + relation, Object: object},
			Chain:        StatementProvenance{Action: action, Effect: EffectAllow},
		}
	}
	deny := func(subject, action string) RelationshipProvenance {
		item := allow(subject, action)
		relation, err := authz.CanonicalActionRegistry().IdentityRelation(action, "organization")
		if err != nil {
			t.Fatal(err)
		}
		item.Relationship.Relation = "deny_" + relation
		item.Chain.Effect = EffectDeny
		return item
	}
	team := authz.TeamMemberUserset("team-1")
	tests := []struct {
		name        string
		provenance  []RelationshipProvenance
		users       []string
		memberships map[string][]string
		want        []string
	}{
		{
			name: "direct user",
			provenance: []RelationshipProvenance{
				allow("user:alice", "organization.admin"), allow("user:alice", "iam.apply"),
			},
			users: []string{"alice"}, memberships: map[string][]string{}, want: []string{"alice"},
		},
		{
			name: "non-empty team and split policies",
			provenance: []RelationshipProvenance{
				allow(team, "organization.admin"), allow("user:alice", "iam.apply"),
			},
			users: []string{"alice"}, memberships: map[string][]string{"alice": {"team-1"}}, want: []string{"alice"},
		},
		{
			name: "empty admin team",
			provenance: []RelationshipProvenance{
				allow(team, "organization.admin"), allow(team, "iam.apply"),
			},
			users: []string{"alice"}, memberships: map[string][]string{"alice": {}}, want: nil,
		},
		{
			name: "explicit deny wins across bindings",
			provenance: []RelationshipProvenance{
				allow(team, "organization.admin"), allow(team, "iam.apply"), deny("user:alice", "iam.apply"),
			},
			users: []string{"alice"}, memberships: map[string][]string{"alice": {"team-1"}}, want: nil,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			compilation := Compilation{OrgID: orgID, Provenance: test.provenance}
			got, err := effectiveAdministrators(compilation, test.users, test.memberships)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("effective administrators = %v, want %v", got, test.want)
			}
		})
	}
}
