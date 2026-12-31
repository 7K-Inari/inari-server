package tenancy

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/types"
)

var ErrMembershipScopeConflict = errors.New("tenancy: team membership scope conflicts with the canonical team")

// ActiveTeamScope resolves canonical organization and group identity from the
// stable team ID. Raw reconciler tuples are never used to infer organization.
func (s *Store) ActiveTeamScope(ctx context.Context, q db.Querier, teamID string) (orgID, groupPath string, err error) {
	err = q.QueryRow(ctx, `SELECT org_id,keycloak_group_path FROM teams
		WHERE id=$1 AND deleted_at IS NULL`, teamID).Scan(&orgID, &groupPath)
	if errors.Is(err, pgx.ErrNoRows) || isSQLState(err, "22P02") {
		return "", "", ErrTeamNotFound
	}
	return orgID, groupPath, err
}

// SyncTeamMembers projects a Keycloak team group's membership into the pure
// users/organization_members/team_memberships projection. Keycloak remains the
// source of truth for team membership; PostgreSQL stores derived current state.
//
// Single-writer discipline: this projection does not emit membership outbox or
// audit events. The ModelV2 IAM projector derives OpenFGA membership from the
// resulting PostgreSQL state; invite/removal flows own their transactional events.
//
// Group absence never implies organization removal. Rejoining through this path
// can reactivate organization_members, but it never reactivates RoleBindings.
func (s *Service) SyncTeamMembers(ctx context.Context, ref authz.TeamGroupRef, members []*types.User) error {
	// Resolve only the lock scope from the stable ID, then take the same
	// organization lock as invitation, removal, and retirement. Active-state
	// validation and the pure DB projection share that lock.
	orgID, _, err := s.store.ActiveTeamScope(ctx, s.db.Pool, ref.TeamID)
	if err != nil {
		return err
	}
	return s.db.WithTx(ctx, func(tx pgx.Tx) error {
		if err := s.store.LockOrgForGuardrail(ctx, tx, orgID); err != nil {
			return err
		}
		validateScope := func() error {
			canonicalOrgID, groupPath, err := s.store.ActiveTeamScope(ctx, tx, ref.TeamID)
			if err != nil {
				return err
			}
			if canonicalOrgID != orgID || (ref.OrgID != "" && ref.OrgID != canonicalOrgID) || (ref.GroupPath != "" && ref.GroupPath != groupPath) {
				return fmt.Errorf("%w: team %s", ErrMembershipScopeConflict, ref.TeamID)
			}
			return nil
		}
		if err := validateScope(); err != nil {
			return err
		}
		keep := make([]string, 0, len(members))
		for _, u := range members {
			if u == nil || u.ID == "" {
				continue
			}
			if err := s.store.UpsertUser(ctx, tx, u); err != nil {
				return err
			}
			if _, err := s.store.UpsertOrganizationMember(ctx, tx, orgID, u.ID); err != nil {
				return err
			}
			if _, err := s.store.AddTeamMembership(ctx, tx, orgID, ref.TeamID, u.ID); err != nil {
				return err
			}
			keep = append(keep, u.ID)
		}
		if err := s.store.RemoveStaleTeamMemberships(ctx, tx, orgID, ref.TeamID, keep); err != nil {
			return err
		}
		return nil
	})
}

// assertTeamReactivationReady requires every retirement for this stable team
// ID to have completed ModelV2 reprojection. Missing and terminal failed
// deliveries both fail closed; an unprovisioned delivery is still pending.
func (s *Service) assertTeamReactivationReady(ctx context.Context, q db.Querier, orgID, teamName string) error {
	var retiredTeamID string
	err := q.QueryRow(ctx, `SELECT id FROM teams WHERE org_id=$1 AND name=$2 AND deleted_at IS NOT NULL`, orgID, teamName).Scan(&retiredTeamID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	const handlerName = "iam-reprojection"
	var pending bool
	if err := q.QueryRow(ctx, `SELECT EXISTS(
		SELECT 1 FROM outbox o
		LEFT JOIN outbox_deliveries d ON d.outbox_event_id=o.id AND d.handler_name=$3
		WHERE o.org_id=$1 AND o.event_type='team.deleted' AND o.payload->>'teamId'=$2
		  AND COALESCE(d.status,'pending')<>'delivered')`, orgID, retiredTeamID, handlerName).Scan(&pending); err != nil {
		return err
	}
	if pending {
		return ErrTeamDeletionPending
	}
	return nil
}

// RemoveStaleTeamMemberships deletes only current rows absent from Keycloak's
// reconciled group. Other teams and the organization-member row are untouched.
func (s *Store) RemoveStaleTeamMemberships(ctx context.Context, q db.Querier, orgID, teamID string, keep []string) error {
	const sql = `DELETE FROM team_memberships WHERE org_id=$1 AND team_id=$2 AND user_id <> ALL($3)`
	_, err := q.Exec(ctx, sql, orgID, teamID, keep)
	return err
}
