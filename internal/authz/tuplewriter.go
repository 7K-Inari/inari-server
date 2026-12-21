package authz

import (
	"context"
	"encoding/json"

	"github.com/7K-Inari/inari-server/internal/types"
)

// TupleWriter consumes outbox events and syncs OpenFGA tuples.
type TupleWriter struct {
	store Store
}

func NewTupleWriter(s Store) *TupleWriter { return &TupleWriter{store: s} }

func (w *TupleWriter) EventTypes() []string {
	return []string{
		types.EventTenantCreated,
		types.EventTenantDeleting,
		types.EventTenantRestored,
		types.EventTeamCreated,
		types.EventTeamDeleted,
		types.EventMembershipAdded,
		types.EventMembershipRemoved,
		types.EventClusterCreated,
		types.EventClusterRevoked,
		types.EventClusterDeleted,
		types.EventClusterDecommissioned,
		types.EventCatalogItemUpserted,
		types.EventDeployRequested,
		types.EventInstanceCreated,
		types.EventInstanceDeleted,
		types.EventCloudAccountRegistered,
		types.EventCloudAccountDeregistered,
		types.EventClusterSetCreated,
		types.EventClusterSetDeleted,
		types.EventPolicyPackAssigned,
		types.EventPolicyPackUnassigned,
		types.EventPolicyPackDeleted,
		types.EventTenantZoneActive,
		types.EventTenantZoneClosed,
		types.EventExtensionRegistered,
		types.EventExtensionUnregistered,
		types.EventRolloutCreated,
		types.EventDriftDetected,
		types.EventRBACMappingsUpdated,
		types.EventRoleCreated,
		types.EventRoleUpdated,
		types.EventRoleDeleted,
	}
}

func (w *TupleWriter) Handle(ctx context.Context, ev *types.OutboxEvent) error {
	switch ev.EventType {
	case types.EventTenantCreated:
		var p types.TenantCreatedPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		return w.writeOrgRoleTuples(ctx, p.OrgID, p.Teams)
	case types.EventTenantDeleting:
		// Defensive sweep (ADR-0006): the Deleter retracts these tuples
		// synchronously; this catches any drift between the snapshot and
		// the live store. Deletes of absent tuples are no-ops.
		var p types.TenantDeletingPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		tuples, err := TuplesForTenantDeletion(&p)
		if err != nil {
			return err
		}
		if len(tuples) == 0 {
			return nil
		}
		return w.store.DeleteTuples(ctx, tuples)
	case types.EventTenantRestored:
		// Decommission denied or cancelled: re-seed the tuples swept at
		// freeze time from the same snapshot (writes are idempotent).
		var p types.TenantDeletingPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		tuples, err := TuplesForTenantDeletion(&p)
		if err != nil {
			return err
		}
		if len(tuples) == 0 {
			return nil
		}
		return w.store.WriteTuples(ctx, tuples)
	case types.EventTeamCreated:
		var p types.TeamCreatedPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		tuples, err := RolePermissionTuples(p.OrgID, p.TeamID, p.Permissions)
		if err != nil {
			return err
		}
		return w.store.WriteTuples(ctx, tuples)
	case types.EventTeamDeleted:
		var p types.TeamCreatedPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		tuples, err := RolePermissionTuples(p.OrgID, p.TeamID, p.Permissions)
		if err != nil {
			return err
		}
		grants, err := resourceTargetGrantTuples(p.TargetGrants)
		if err != nil {
			return err
		}
		tuples = append(tuples, grants...)
		members, err := w.store.ReadTuples(ctx, TeamObject(p.TeamID), RelationMember)
		if err != nil {
			return err
		}
		tuples = append(tuples, members...)
		// OpenFGA accepts at most 100 deletions per write. Large teams must not
		// make the entire team.deleted event fail after members are included.
		for len(tuples) > 0 {
			batch := tuples
			if len(batch) > 100 {
				batch = batch[:100]
			}
			if err := w.store.DeleteTuples(ctx, batch); err != nil {
				return err
			}
			tuples = tuples[len(batch):]
		}
		return nil
	case types.EventMembershipAdded, types.EventMembershipRemoved:
		var p types.MembershipPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		tuple, err := MembershipTuple(p.UserID, p.TeamID)
		if err != nil {
			return err
		}
		if ev.EventType == types.EventMembershipAdded {
			return w.store.WriteTuples(ctx, []Tuple{tuple})
		}
		return w.store.DeleteTuples(ctx, []Tuple{tuple})
	case types.EventClusterCreated, types.EventClusterRevoked, types.EventClusterDeleted, types.EventClusterDecommissioned:
		var p types.ClusterPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		tuple, err := ParentTuple(TypeCluster, p.ClusterID, OrgObject(p.OrgID))
		if err != nil {
			return err
		}
		if ev.EventType == types.EventClusterCreated {
			return w.store.WriteTuples(ctx, []Tuple{tuple})
		}
		return w.store.DeleteTuples(ctx, []Tuple{tuple})
	case types.EventCatalogItemUpserted:
		var p types.CatalogItemPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		if p.OrgID == "" {
			return nil // global curated/platform items are public to all orgs
		}
		return w.store.WriteTuples(ctx, []Tuple{{
			User: OrgObject(p.OrgID), Relation: RelationParent, Object: CatalogItemObject(p.ItemID),
		}})
	case types.EventDeployRequested, types.EventInstanceCreated:
		var p types.DeployRequestedPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		tuple, err := ParentTuple(TypeResourceInstance, p.InstanceID, ClusterObject(p.ClusterID))
		if err != nil {
			return err
		}
		return w.store.WriteTuples(ctx, []Tuple{tuple})
	case types.EventInstanceDeleted:
		var p types.InstancePayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		tuple, err := ParentTuple(TypeResourceInstance, p.InstanceID, ClusterObject(p.ClusterID))
		if err != nil {
			return err
		}
		return w.store.DeleteTuples(ctx, []Tuple{tuple})
	case types.EventCloudAccountRegistered:
		var p types.CloudAccountPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		return w.store.WriteTuples(ctx, []Tuple{{
			User: OrgObject(p.OrgID), Relation: RelationParent, Object: CloudAccountObject(p.AccountID),
		}})
	case types.EventTenantZoneActive:
		// The zone joins the hierarchy under its own (wired) organization.
		var p types.TenantZonePayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		if p.ZoneOrgID == "" {
			return nil
		}
		return w.store.WriteTuples(ctx, []Tuple{{
			User: OrgObject(p.ZoneOrgID), Relation: RelationParent, Object: TenantZoneObject(p.ZoneID),
		}})
	case types.EventTenantZoneClosed:
		var p types.TenantZonePayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		if p.ZoneOrgID == "" {
			return nil
		}
		return w.store.DeleteTuples(ctx, []Tuple{{
			User: OrgObject(p.ZoneOrgID), Relation: RelationParent, Object: TenantZoneObject(p.ZoneID),
		}})
	case types.EventCloudAccountDeregistered:
		var p types.CloudAccountPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		return w.store.DeleteTuples(ctx, []Tuple{{
			User: OrgObject(p.OrgID), Relation: RelationParent, Object: CloudAccountObject(p.AccountID),
		}})
	case types.EventClusterSetCreated:
		var p types.ClusterSetPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		return w.store.WriteTuples(ctx, []Tuple{{
			User: OrgObject(p.OrgID), Relation: RelationParent, Object: ClusterSetObject(p.ClusterSetID),
		}})
	case types.EventClusterSetDeleted:
		var p types.ClusterSetPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		return w.store.DeleteTuples(ctx, []Tuple{{
			User: OrgObject(p.OrgID), Relation: RelationParent, Object: ClusterSetObject(p.ClusterSetID),
		}})
	case types.EventPolicyPackAssigned:
		var p types.PolicyPackAssignedPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		tuple, err := ParentTuple(TypePolicyPack, p.PackID, OrgObject(p.OrgID))
		if err != nil {
			return err
		}
		return w.store.WriteTuples(ctx, []Tuple{tuple})
	case types.EventPolicyPackUnassigned:
		// The pack still exists and may have other assignments. Only pack
		// deletion retracts its parent edge.
		var p types.PolicyPackAssignedPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		return nil
	case types.EventPolicyPackDeleted:
		var p types.PolicyPackAssignedPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		tuple, err := ParentTuple(TypePolicyPack, p.PackID, OrgObject(p.OrgID))
		if err != nil {
			return err
		}
		return w.store.DeleteTuples(ctx, []Tuple{tuple})
	case types.EventExtensionRegistered:
		var p types.ExtensionPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		if p.OrgID == "" {
			return nil // platform-global extensions: invoke is granted per-org later
		}
		return w.store.WriteTuples(ctx, []Tuple{{
			User: OrgObject(p.OrgID), Relation: RelationParent, Object: ExtensionObject(p.ExtensionID),
		}})
	case types.EventExtensionUnregistered:
		var p types.ExtensionPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		if p.OrgID == "" {
			return nil
		}
		return w.store.DeleteTuples(ctx, []Tuple{{
			User: OrgObject(p.OrgID), Relation: RelationParent, Object: ExtensionObject(p.ExtensionID),
		}})
	case types.EventRolloutCreated:
		var p types.RolloutPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		return w.store.WriteTuples(ctx, []Tuple{{
			User: OrgObject(p.OrgID), Relation: RelationParent, Object: RolloutObject(p.RolloutID),
		}})
	case types.EventDriftDetected:
		var p types.DriftPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		return w.store.WriteTuples(ctx, []Tuple{{
			User: OrgObject(p.OrgID), Relation: RelationParent, Object: DriftEventObject(p.DriftID),
		}})
	case types.EventRBACMappingsUpdated:
		var p types.RBACMappingsPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		var del, add []Tuple
		for _, c := range p.Changes {
			oldTuples, err := RolePermissionTuples(p.OrgID, c.TeamID, c.OldPermissions)
			if err != nil {
				return err
			}
			newTuples, err := RolePermissionTuples(p.OrgID, c.TeamID, c.NewPermissions)
			if err != nil {
				return err
			}
			del = append(del, oldTuples...)
			add = append(add, newTuples...)
		}
		if len(del) > 0 {
			if err := w.store.DeleteTuples(ctx, del); err != nil {
				return err
			}
		}
		if len(add) > 0 {
			return w.store.WriteTuples(ctx, add)
		}
	case types.EventRoleCreated:
		// A fresh role has no bound teams, so no tuples to write; the event
		// exists for audit/rbacmaterialize.
		return nil
	case types.EventRoleUpdated:
		// Permission bundle changed: rewrite the org tuples of every team
		// bound to the role from the payload snapshots.
		var p types.RolePayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		var del, add []Tuple
		for _, teamID := range p.TeamIDs {
			oldTuples, err := RolePermissionTuples(p.OrgID, teamID, p.OldPermissions)
			if err != nil {
				return err
			}
			newTuples, err := RolePermissionTuples(p.OrgID, teamID, p.NewPermissions)
			if err != nil {
				return err
			}
			del = append(del, oldTuples...)
			add = append(add, newTuples...)
		}
		if len(del) > 0 {
			if err := w.store.DeleteTuples(ctx, del); err != nil {
				return err
			}
		}
		if len(add) > 0 {
			return w.store.WriteTuples(ctx, add)
		}
	case types.EventRoleDeleted:
		// Deleting a role with bound teams is rejected, so there is nothing
		// to retract; retract defensively if TeamIDs ever arrives non-empty.
		var p types.RolePayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return err
		}
		var del []Tuple
		for _, teamID := range p.TeamIDs {
			oldTuples, err := RolePermissionTuples(p.OrgID, teamID, p.OldPermissions)
			if err != nil {
				return err
			}
			del = append(del, oldTuples...)
		}
		if len(del) > 0 {
			return w.store.DeleteTuples(ctx, del)
		}
	}
	return nil
}

// writeOrgRoleTuples seeds org permission tuples: each team grants one
// tuple per permission in its role's bundle.
func (w *TupleWriter) writeOrgRoleTuples(ctx context.Context, orgID string, teams []types.TeamSeed) error {
	var tuples []Tuple
	for _, team := range teams {
		teamTuples, err := RolePermissionTuples(orgID, team.TeamID, team.Permissions)
		if err != nil {
			return err
		}
		tuples = append(tuples, teamTuples...)
	}
	if len(tuples) == 0 {
		return nil
	}
	return w.store.WriteTuples(ctx, tuples)
}
