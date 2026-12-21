package authz

import (
	"fmt"
	"sort"
	"strings"

	"github.com/7K-Inari/inari-server/internal/types"
)

// ObjectRelation identifies one writable object/relation pair managed by the
// authorization projection.
type ObjectRelation struct {
	Object   string
	Relation string
}

// RolePermissionTuples builds team#member grants for an organization's role
// permission bundle. Input order is retained for event compatibility; full
// projections use CanonicalTuples for deterministic global ordering.
func RolePermissionTuples(orgID, teamID string, permissions []string) ([]Tuple, error) {
	if orgID == "" || teamID == "" {
		return nil, fmt.Errorf("authz: org and team are required")
	}
	tuples := make([]Tuple, 0, len(permissions))
	seen := make(map[string]bool, len(permissions))
	for _, permission := range permissions {
		relation, ok := PermissionRelation(permission)
		if !ok {
			return nil, fmt.Errorf("authz: unknown permission %q", permission)
		}
		if seen[relation] {
			continue
		}
		seen[relation] = true
		tuples = append(tuples, Tuple{User: TeamMemberUserset(teamID), Relation: relation, Object: OrgObject(orgID)})
	}
	return tuples, nil
}

// MembershipTuple builds one user membership in a team.
func MembershipTuple(userID, teamID string) (Tuple, error) {
	if userID == "" || teamID == "" {
		return Tuple{}, fmt.Errorf("authz: user and team are required")
	}
	return Tuple{User: UserObject(userID), Relation: RelationMember, Object: TeamObject(teamID)}, nil
}

// ParentTuple builds one resource parent edge. parent is an already
// fully-qualified organization or cluster object.
func ParentTuple(objectType, objectID, parent string) (Tuple, error) {
	if objectID == "" || parent == "" {
		return Tuple{}, fmt.Errorf("authz: parent and object are required")
	}
	var object string
	switch objectType {
	case TypeCluster:
		object = ClusterObject(objectID)
	case TypeCatalogItem:
		object = CatalogItemObject(objectID)
	case TypeResourceInstance:
		object = ResourceInstanceObject(objectID)
	case TypeCloudAccount:
		object = CloudAccountObject(objectID)
	case TypePolicyPack:
		object = PolicyPackObject(objectID)
	case TypeClusterSet:
		object = ClusterSetObject(objectID)
	case TypeTenantZone:
		object = TenantZoneObject(objectID)
	case TypeExtension:
		object = ExtensionObject(objectID)
	case TypeRollout:
		object = RolloutObject(objectID)
	case TypeDriftEvent:
		object = DriftEventObject(objectID)
	case TypeResourceTarget:
		object = ResourceTargetObject(objectID)
	default:
		return Tuple{}, fmt.Errorf("authz: unknown parent object type %q", objectType)
	}
	if !strings.HasPrefix(parent, TypeOrganization+":") && !strings.HasPrefix(parent, TypeCluster+":") {
		return Tuple{}, fmt.Errorf("authz: invalid parent object %q", parent)
	}
	if objectType == TypeResourceInstance && !strings.HasPrefix(parent, TypeCluster+":") {
		return Tuple{}, fmt.Errorf("authz: resource instance parent must be a cluster")
	}
	if objectType != TypeResourceInstance && !strings.HasPrefix(parent, TypeOrganization+":") {
		return Tuple{}, fmt.Errorf("authz: %s parent must be an organization", objectType)
	}
	return Tuple{User: parent, Relation: RelationParent, Object: object}, nil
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

// ResourceTargetGrantTuple builds one exact team grant on a resource target.
func ResourceTargetGrantTuple(grant types.ResourceTargetGrant) (Tuple, error) {
	if grant.TargetID == "" || grant.TeamID == "" {
		return Tuple{}, fmt.Errorf("authz: resource target and team are required")
	}
	var relation string
	switch grant.Relation {
	case "view":
		relation = RelationViewGrant
	case "use":
		relation = RelationUseGrant
	case "provision":
		relation = RelationProvisionGrant
	default:
		return Tuple{}, fmt.Errorf("authz: unknown resource target grant %q", grant.Relation)
	}
	return Tuple{User: TeamMemberUserset(grant.TeamID), Relation: relation, Object: ResourceTargetObject(grant.TargetID)}, nil
}

// ResourceTargetTuples builds a target parent and all of its exact grants.
func ResourceTargetTuples(orgID, targetID string, grants []types.ResourceTargetGrant) ([]Tuple, error) {
	parent, err := ParentTuple(TypeResourceTarget, targetID, OrgObject(orgID))
	if err != nil {
		return nil, err
	}
	tuples := []Tuple{parent}
	for _, grant := range grants {
		if grant.TargetID != targetID {
			return nil, fmt.Errorf("authz: grant target %q does not match %q", grant.TargetID, targetID)
		}
		tuple, err := ResourceTargetGrantTuple(grant)
		if err != nil {
			return nil, err
		}
		tuples = append(tuples, tuple)
	}
	return tuples, nil
}

// ManagedRelations returns the writable relations converged by a full rebuild.
// platform.superuser is deliberately excluded as independently managed
// break-glass access.
func ManagedRelations() []ObjectRelation {
	relations := []ObjectRelation{
		{Object: TypeTeam, Relation: RelationMember},
		{Object: TypePlatform, Relation: RelationOrgCreator},
	}
	for _, permission := range PermissionCatalog() {
		relation, _ := PermissionRelation(permission.Slug)
		relations = append(relations, ObjectRelation{Object: TypeOrganization, Relation: relation})
	}
	for _, objectType := range []string{
		TypeCluster, TypeCatalogItem, TypeResourceInstance, TypeCloudAccount,
		TypePolicyPack, TypeClusterSet, TypeTenantZone, TypeExtension,
		TypeRollout, TypeDriftEvent, TypeResourceTarget,
	} {
		relations = append(relations, ObjectRelation{Object: objectType, Relation: RelationParent})
	}
	for _, relation := range []string{RelationViewGrant, RelationUseGrant, RelationProvisionGrant} {
		relations = append(relations, ObjectRelation{Object: TypeResourceTarget, Relation: relation})
	}
	sort.Slice(relations, func(i, j int) bool {
		if relations[i].Object != relations[j].Object {
			return relations[i].Object < relations[j].Object
		}
		return relations[i].Relation < relations[j].Relation
	})
	return relations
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
