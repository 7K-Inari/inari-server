package authzrebuild

import (
	"fmt"
	"sort"
	"strings"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/types"
)

// BuildProjection converts one complete source snapshot into deterministic
// desired OpenFGA tuples.
func BuildProjection(snapshot Snapshot) (Projection, error) {
	active := make(map[string]bool, len(snapshot.Organizations))
	for _, organization := range snapshot.Organizations {
		if organization.ID == "" {
			return Projection{}, fmt.Errorf("authzrebuild: empty organization ID")
		}
		if organization.Status == "active" {
			active[organization.ID] = true
		}
	}
	projection := Projection{}
	for orgID := range active {
		projection.ActiveOrganizations = append(projection.ActiveOrganizations, orgID)
	}
	sort.Strings(projection.ActiveOrganizations)

	teamByID := make(map[string]authz.TeamGroupRef, len(snapshot.Teams))
	var tuples []authz.Tuple
	for _, team := range snapshot.Teams {
		if !active[team.OrgID] {
			continue
		}
		if team.TeamID == "" {
			return Projection{}, fmt.Errorf("authzrebuild: empty team ID")
		}
		teamByID[team.TeamID] = team
		projection.Teams = append(projection.Teams, team)
		roleTuples, err := authz.RolePermissionTuples(team.OrgID, team.TeamID, team.Permissions)
		if err != nil {
			return Projection{}, err
		}
		tuples = append(tuples, roleTuples...)
	}
	sort.Slice(projection.Teams, func(i, j int) bool {
		if projection.Teams[i].OrgID != projection.Teams[j].OrgID {
			return projection.Teams[i].OrgID < projection.Teams[j].OrgID
		}
		return projection.Teams[i].TeamID < projection.Teams[j].TeamID
	})

	for _, membership := range snapshot.Memberships {
		team, ok := teamByID[membership.TeamID]
		if !ok || !active[team.OrgID] {
			return Projection{}, fmt.Errorf("authzrebuild: membership for unknown or inactive team %q", membership.TeamID)
		}
		tuple, err := authz.MembershipTuple(membership.UserID, membership.TeamID)
		if err != nil {
			return Projection{}, err
		}
		tuples = append(tuples, tuple)
	}
	adminTuples, err := authz.PlatformAdminTuples(snapshot.PlatformAdmins)
	if err != nil {
		return Projection{}, err
	}
	tuples = append(tuples, adminTuples...)

	clusterOrg := make(map[string]string)
	targets := make(map[string]string)
	for _, parent := range snapshot.Parents {
		switch parent.ObjectType {
		case authz.TypeCluster:
			clusterOrg[parent.ObjectID] = parent.OrgID
		case authz.TypeResourceTarget:
			if active[parent.OrgID] {
				targets[parent.ObjectID] = parent.OrgID
			}
		}
	}
	for _, parent := range snapshot.Parents {
		if parent.ObjectType == authz.TypeCatalogItem {
			owners := uniqueStrings(parent.Owners)
			if len(owners) == 0 {
				if strings.HasPrefix(parent.ObjectID, "component:") {
					return Projection{}, fmt.Errorf("authzrebuild: catalog component %q has no persisted org owner", parent.ObjectID)
				}
				continue
			}
			if len(owners) != 1 {
				return Projection{}, fmt.Errorf("authzrebuild: catalog item %q has conflicting org owners", parent.ObjectID)
			}
			if !active[owners[0]] {
				continue
			}
			tuple, err := authz.ParentTuple(parent.ObjectType, parent.ObjectID, authz.OrgObject(owners[0]))
			if err != nil {
				return Projection{}, err
			}
			tuples = append(tuples, tuple)
			continue
		}
		if !active[parent.OrgID] {
			continue
		}
		switch parent.ObjectType {
		case authz.TypeCluster:
			if parent.State == "revoked" || parent.State == "decommissioned" {
				continue
			}
		case authz.TypeTenantZone:
			if !zoneProjectsAuthorization(parent.State) {
				continue
			}
		case authz.TypeResourceInstance:
			if parent.ParentID == "" || clusterOrg[parent.ParentID] != parent.OrgID {
				return Projection{}, fmt.Errorf("authzrebuild: instance %q and cluster %q have different tenant scope", parent.ObjectID, parent.ParentID)
			}
		}
		parentObject := authz.OrgObject(parent.OrgID)
		if parent.ObjectType == authz.TypeResourceInstance {
			parentObject = authz.ClusterObject(parent.ParentID)
		}
		tuple, err := authz.ParentTuple(parent.ObjectType, parent.ObjectID, parentObject)
		if err != nil {
			return Projection{}, err
		}
		tuples = append(tuples, tuple)
	}

	for _, grant := range snapshot.TargetGrants {
		if !active[grant.OrgID] {
			continue
		}
		if targets[grant.TargetID] != grant.OrgID {
			return Projection{}, fmt.Errorf("authzrebuild: grant target %q is missing or cross-tenant", grant.TargetID)
		}
		team, ok := teamByID[grant.TeamID]
		if !ok || team.OrgID != grant.OrgID {
			return Projection{}, fmt.Errorf("authzrebuild: grant team %q is missing or cross-tenant", grant.TeamID)
		}
		tuple, err := authz.ResourceTargetGrantTuple(types.ResourceTargetGrant{TargetID: grant.TargetID, TeamID: grant.TeamID, Relation: grant.Relation})
		if err != nil {
			return Projection{}, err
		}
		tuples = append(tuples, tuple)
	}
	projection.Tuples = authz.CanonicalTuples(tuples)
	return projection, nil
}

func zoneProjectsAuthorization(state string) bool {
	switch state {
	case "active", "failed", "manual_intervention", "decommission_pending_approval", "cordoning", "draining", "decommissioning":
		return true
	default:
		return false
	}
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]bool, len(values))
	var out []string
	for _, value := range values {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}
