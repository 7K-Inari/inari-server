// Tenant-deletion tuple retraction (ADR-0006). TuplesForTenantDeletion is
// shared by the tenancy Deleter's synchronous cleanup step and the
// TupleWriter's defensive tenant.deleting sweep.
package authz

import (
	"github.com/7K-Inari/inari-server/internal/types"
)

// TuplesForTenantDeletion flattens a TenantDeletingPayload into the exact
// OpenFGA tuple set to retract: org permission tuples per team, team member
// tuples, and org parent tuples per child object.
func TuplesForTenantDeletion(p *types.TenantDeletingPayload) ([]Tuple, error) {
	var tuples []Tuple
	for _, team := range p.Teams {
		teamTuples, err := RolePermissionTuples(p.OrgID, team.TeamID, team.Permissions)
		if err != nil {
			return nil, err
		}
		tuples = append(tuples, teamTuples...)
	}
	for _, member := range p.Members {
		tuple, err := MembershipTuple(member.UserID, member.TeamID)
		if err != nil {
			return nil, err
		}
		tuples = append(tuples, tuple)
	}
	for objectType, ids := range p.Objects {
		for _, id := range ids {
			tuple, err := ParentTuple(objectType, id, OrgObject(p.OrgID))
			if err != nil {
				return nil, err
			}
			tuples = append(tuples, tuple)
		}
	}
	grants, err := resourceTargetGrantTuples(p.TargetGrants)
	if err != nil {
		return nil, err
	}
	return append(tuples, grants...), nil
}

func resourceTargetGrantTuples(grants []types.ResourceTargetGrant) ([]Tuple, error) {
	out := make([]Tuple, 0, len(grants))
	for _, grant := range grants {
		tuple, err := ResourceTargetGrantTuple(grant)
		if err != nil {
			return nil, err
		}
		out = append(out, tuple)
	}
	return out, nil
}
