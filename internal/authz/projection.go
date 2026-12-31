package authz

import (
	"fmt"
	"sort"
)

// ObjectRelation identifies one writable object/relation pair managed by the
// ModelV2 authorization projection.
type ObjectRelation struct {
	Object   string
	Relation string
}

// MembershipTuple builds one user membership in a team.
func MembershipTuple(userID, teamID string) (Tuple, error) {
	if userID == "" || teamID == "" {
		return Tuple{}, fmt.Errorf("authz: user and team are required")
	}
	return Tuple{User: UserObject(userID), Relation: RelationMember, Object: TeamObject(teamID)}, nil
}

// PlatformAdminTuples builds the Keycloak-managed platform org_creator set.
func PlatformAdminTuples(userIDs []string) ([]Tuple, error) {
	tuples := make([]Tuple, 0, len(userIDs))
	for _, userID := range userIDs {
		if userID == "" {
			return nil, fmt.Errorf("authz: empty platform admin user ID")
		}
		tuples = append(tuples, Tuple{User: UserObject(userID), Relation: RelationOrgCreator, Object: ObjectPlatform})
	}
	return CanonicalTuples(tuples), nil
}

// CanonicalTuples sorts and deduplicates relationship facts.
func CanonicalTuples(tuples []Tuple) []Tuple {
	byKey := make(map[Tuple]Tuple, len(tuples))
	for _, tuple := range tuples {
		byKey[tuple] = tuple
	}
	out := make([]Tuple, 0, len(byKey))
	for _, tuple := range byKey {
		out = append(out, tuple)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Object != out[j].Object {
			return out[i].Object < out[j].Object
		}
		if out[i].Relation != out[j].Relation {
			return out[i].Relation < out[j].Relation
		}
		return out[i].User < out[j].User
	})
	return out
}
