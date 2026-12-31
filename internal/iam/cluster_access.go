package iam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/types"
)

const EventClusterAccessGrantsChanged = "cluster.access_grants.changed"

// ClusterAccessApplication is the IAM-owned, event-emitting native grant path.
// Existing Store methods remain no-event compatibility APIs over the same helpers.
type ClusterAccessApplication struct {
	database *db.DB
	store    *Store
	audit    *audit.Store
}

func NewClusterAccessApplication(database *db.DB, auditStore *audit.Store) (*ClusterAccessApplication, error) {
	if database == nil || database.Pool == nil {
		return nil, errors.New("iam cluster access database is required")
	}
	if auditStore == nil {
		auditStore = audit.NewStore()
	}
	return &ClusterAccessApplication{database: database, store: NewStore(database), audit: auditStore}, nil
}

// ProposeClusterRegistrationDefaults composes proposed defaults into the caller's
// existing cluster-registration transaction. The pgx.Tx parameter makes an
// independent/nested transaction impossible by contract.
func (a *ClusterAccessApplication) ProposeClusterRegistrationDefaults(ctx context.Context, tx pgx.Tx, orgID, clusterID, actor string) error {
	if a == nil || a.store == nil || tx == nil {
		return errors.New("iam: cluster registration transaction is required")
	}
	if err := lockGlobalMaintenanceShared(ctx, tx); err != nil {
		return err
	}
	library, err := DefaultDefinitions(orgID)
	if err != nil {
		return err
	}
	if len(library.ClusterGrantProposals) == 0 {
		return errors.New("iam: cluster registration has no default grant proposals")
	}
	for _, proposal := range library.ClusterGrantProposals {
		grant, err := createClusterAccessGrant(ctx, tx, orgID, clusterID, proposal.Team, proposal.Profile, actor)
		if err != nil {
			return mapWriteError(err)
		}
		if err := a.recordGrantMutation(ctx, tx, "cluster_access_grant.proposed", grant, actor); err != nil {
			return err
		}
	}
	return nil
}

func (a *ClusterAccessApplication) ListClusterAccessGrants(ctx context.Context, orgID, clusterID string) ([]ClusterAccessGrant, error) {
	if a == nil || a.store == nil {
		return nil, errors.New("iam: cluster access application is not configured")
	}
	if clusterID == "" {
		return nil, &ValidationError{Field: "clusterId", Code: "required", Message: "cluster ID is required"}
	}
	grants, err := a.store.ListClusterAccessGrants(ctx, orgID)
	if err != nil {
		return nil, err
	}
	out := make([]ClusterAccessGrant, 0)
	for _, grant := range grants {
		if grant.ClusterID == clusterID {
			out = append(out, grant)
		}
	}
	return out, nil
}

// ProposeClusterAccessGrant creates one reviewable native grant. An active
// grant for the same exact org/cluster/team is returned unchanged when its
// profile matches, making crash retries free of duplicate audit/outbox events.
// A conflicting active profile fails rather than silently changing access.
func (a *ClusterAccessApplication) ProposeClusterAccessGrant(ctx context.Context, orgID, clusterID, team string, profile ClusterAccessProfile, actor string) (ClusterAccessGrant, error) {
	if !validClusterAccessProfile(profile) {
		return ClusterAccessGrant{}, &ValidationError{Field: "profile", Code: "invalid_profile", Message: "unknown ClusterAccessGrant profile"}
	}
	var result ClusterAccessGrant
	err := a.database.WithTx(ctx, func(tx pgx.Tx) error {
		if err := lockGlobalMaintenanceShared(ctx, tx); err != nil {
			return err
		}
		if err := lockActiveLifecycleOrganization(ctx, tx, orgID); err != nil {
			return err
		}
		var teamID string
		err := tx.QueryRow(ctx, `SELECT id FROM teams WHERE org_id=$1 AND name=$2 AND deleted_at IS NULL`, orgID, team).Scan(&teamID)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: team %s", ErrInactiveSubject, team)
		}
		if err != nil {
			return err
		}
		var existingID string
		err = tx.QueryRow(ctx, `SELECT id FROM cluster_access_grants
			WHERE org_id=$1 AND cluster_id=$2 AND team_id=$3 AND state<>'deactivated'`, orgID, clusterID, teamID).Scan(&existingID)
		if err == nil {
			existing, err := getGrantForUpdate(ctx, tx, orgID, existingID)
			if err != nil {
				return err
			}
			if existing.Profile != profile {
				return fmt.Errorf("%w: active grant already exists for team %s", ErrConflict, team)
			}
			result = existing
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		result, err = createClusterAccessGrant(ctx, tx, orgID, clusterID, team, profile, actor)
		if err != nil {
			return mapWriteError(err)
		}
		return a.recordGrantMutation(ctx, tx, "cluster_access_grant.proposed", result, actor)
	})
	return result, err
}

func (a *ClusterAccessApplication) AdjustClusterAccessGrant(ctx context.Context, orgID, id string, profile ClusterAccessProfile, expectedRevision int64, actor string) (ClusterAccessGrant, error) {
	var result ClusterAccessGrant
	err := a.database.WithTx(ctx, func(tx pgx.Tx) error {
		if err := lockGlobalMaintenanceShared(ctx, tx); err != nil {
			return err
		}
		var err error
		result, err = adjustClusterAccessGrant(ctx, tx, orgID, id, profile, expectedRevision, actor)
		if err != nil {
			return err
		}
		return a.recordGrantMutation(ctx, tx, "cluster_access_grant.adjusted", result, actor)
	})
	return result, err
}

func (a *ClusterAccessApplication) ConfirmClusterAccessGrant(ctx context.Context, orgID, id string, expectedRevision int64, actor string) (ClusterAccessGrant, error) {
	var result ClusterAccessGrant
	err := a.database.WithTx(ctx, func(tx pgx.Tx) error {
		if err := lockGlobalMaintenanceShared(ctx, tx); err != nil {
			return err
		}
		var err error
		result, err = confirmClusterAccessGrant(ctx, tx, orgID, id, expectedRevision, actor)
		if err != nil {
			return err
		}
		return a.recordGrantMutation(ctx, tx, "cluster_access_grant.confirmed", result, actor)
	})
	return result, err
}

func (a *ClusterAccessApplication) DeactivateClusterAccessGrant(ctx context.Context, orgID, id string, expectedRevision int64, actor string) (ClusterAccessGrant, error) {
	var result ClusterAccessGrant
	err := a.database.WithTx(ctx, func(tx pgx.Tx) error {
		if err := lockGlobalMaintenanceShared(ctx, tx); err != nil {
			return err
		}
		var err error
		result, err = deactivateClusterAccessGrant(ctx, tx, orgID, id, expectedRevision)
		if err != nil {
			return err
		}
		return a.recordGrantMutation(ctx, tx, "cluster_access_grant.deactivated", result, actor)
	})
	return result, err
}

type clusterAccessGrantEventPayload struct {
	OrgID     string `json:"orgId"`
	ClusterID string `json:"clusterId"`
	GrantID   string `json:"grantId"`
	Revision  int64  `json:"revision"`
	Actor     string `json:"actor"`
}

func (a *ClusterAccessApplication) recordGrantMutation(ctx context.Context, q db.Querier, action string, grant ClusterAccessGrant, actor string) error {
	if a == nil || a.audit == nil {
		return errors.New("iam: cluster access audit store is not configured")
	}
	payload := clusterAccessGrantEventPayload{OrgID: grant.OrgID, ClusterID: grant.ClusterID, GrantID: grant.ID, Revision: grant.Revision, Actor: actor}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if err := a.audit.Record(ctx, q, &types.AuditEvent{OrgID: grant.OrgID, Actor: actor, Action: action, ObjectType: "cluster_access_grant", ObjectID: grant.ID, Payload: raw}); err != nil {
		return err
	}
	return audit.AppendOutbox(ctx, q, grant.OrgID, EventClusterAccessGrantsChanged, payload)
}

// createClusterAccessGrant is the single transaction-scoped create lifecycle
// used by both Store and ClusterAccessApplication.
func createClusterAccessGrant(ctx context.Context, q db.Querier, orgID, clusterID, team string, profile ClusterAccessProfile, actor string) (ClusterAccessGrant, error) {
	if !validClusterAccessProfile(profile) {
		return ClusterAccessGrant{}, &ValidationError{Field: "profile", Code: "invalid_profile", Message: "unknown ClusterAccessGrant profile"}
	}
	var grant ClusterAccessGrant
	if err := lockActiveLifecycleOrganization(ctx, q, orgID); err != nil {
		return ClusterAccessGrant{}, err
	}
	var clusterExists bool
	if err := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM clusters WHERE org_id=$1 AND id=$2)`, orgID, clusterID).Scan(&clusterExists); err != nil {
		return ClusterAccessGrant{}, err
	}
	if !clusterExists {
		return ClusterAccessGrant{}, fmt.Errorf("%w: cluster %s", ErrInvalidReference, clusterID)
	}
	var teamID string
	err := q.QueryRow(ctx, `SELECT id FROM teams WHERE org_id=$1 AND name=$2 AND deleted_at IS NULL`, orgID, team).Scan(&teamID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ClusterAccessGrant{}, fmt.Errorf("%w: team %s", ErrInactiveSubject, team)
	}
	if err != nil {
		return ClusterAccessGrant{}, err
	}
	grant = ClusterAccessGrant{OrgID: orgID, ClusterID: clusterID, TeamID: teamID, Profile: profile, State: GrantProposed, Revision: 1, ProposedBy: actor}
	err = q.QueryRow(ctx, `INSERT INTO cluster_access_grants(org_id,cluster_id,team_id,profile,proposed_by)
		VALUES ($1,$2,$3,$4,$5) RETURNING id,created_at,updated_at`, orgID, clusterID, teamID, profile, actor).Scan(&grant.ID, &grant.CreatedAt, &grant.UpdatedAt)
	return grant, err
}

func adjustClusterAccessGrant(ctx context.Context, q db.Querier, orgID, id string, profile ClusterAccessProfile, expectedRevision int64, actor string) (ClusterAccessGrant, error) {
	if !validClusterAccessProfile(profile) {
		return ClusterAccessGrant{}, &ValidationError{Field: "profile", Code: "invalid_profile", Message: "unknown ClusterAccessGrant profile"}
	}
	grant, err := getGrantForUpdate(ctx, q, orgID, id)
	if err != nil {
		return ClusterAccessGrant{}, err
	}
	if grant.Revision != expectedRevision {
		return ClusterAccessGrant{}, ErrStaleRevision
	}
	if grant.State != GrantProposed {
		return ClusterAccessGrant{}, fmt.Errorf("%w: only proposed grants can be adjusted", ErrConflict)
	}
	result := grant
	result.Profile = profile
	result.Revision++
	result.ProposedBy = actor
	err = q.QueryRow(ctx, `UPDATE cluster_access_grants SET profile=$3,proposed_by=$4,revision=revision+1,updated_at=now()
		WHERE org_id=$1 AND id=$2 RETURNING updated_at`, orgID, id, profile, actor).Scan(&result.UpdatedAt)
	return result, err
}

func confirmClusterAccessGrant(ctx context.Context, q db.Querier, orgID, id string, expectedRevision int64, actor string) (ClusterAccessGrant, error) {
	if strings.TrimSpace(actor) == "" {
		return ClusterAccessGrant{}, &ValidationError{Field: "actor", Code: "required", Message: "confirmation actor is required"}
	}
	if err := lockActiveLifecycleOrganization(ctx, q, orgID); err != nil {
		return ClusterAccessGrant{}, err
	}
	grant, err := getGrantForUpdate(ctx, q, orgID, id)
	if err != nil {
		return ClusterAccessGrant{}, err
	}
	if grant.Revision != expectedRevision {
		return ClusterAccessGrant{}, ErrStaleRevision
	}
	if grant.State != GrantProposed {
		return ClusterAccessGrant{}, fmt.Errorf("%w: only proposed grants can be confirmed", ErrConflict)
	}
	var activeTeam bool
	if err := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM teams WHERE org_id=$1 AND id=$2 AND deleted_at IS NULL)`, orgID, grant.TeamID).Scan(&activeTeam); err != nil {
		return ClusterAccessGrant{}, err
	}
	if !activeTeam {
		return ClusterAccessGrant{}, fmt.Errorf("%w: team %s", ErrInactiveSubject, grant.TeamID)
	}
	result := grant
	result.State = GrantConfirmed
	result.Revision++
	result.ConfirmedBy = actor
	var confirmedAt time.Time
	if err := q.QueryRow(ctx, `UPDATE cluster_access_grants SET state='confirmed',confirmed_by=$3,confirmed_at=now(),revision=revision+1,updated_at=now()
		WHERE org_id=$1 AND id=$2 RETURNING confirmed_at,updated_at`, orgID, id, actor).Scan(&confirmedAt, &result.UpdatedAt); err != nil {
		return ClusterAccessGrant{}, err
	}
	result.ConfirmedAt = &confirmedAt
	return result, nil
}

func deactivateClusterAccessGrant(ctx context.Context, q db.Querier, orgID, id string, expectedRevision int64) (ClusterAccessGrant, error) {
	grant, err := getGrantForUpdate(ctx, q, orgID, id)
	if err != nil {
		return ClusterAccessGrant{}, err
	}
	if grant.Revision != expectedRevision {
		return ClusterAccessGrant{}, ErrStaleRevision
	}
	if grant.State == GrantDeactivated {
		return ClusterAccessGrant{}, fmt.Errorf("%w: grant is already deactivated", ErrConflict)
	}
	result := grant
	result.State = GrantDeactivated
	result.Revision++
	var deactivatedAt time.Time
	if err := q.QueryRow(ctx, `UPDATE cluster_access_grants SET state='deactivated',deactivated_at=now(),revision=revision+1,updated_at=now()
		WHERE org_id=$1 AND id=$2 RETURNING deactivated_at,updated_at`, orgID, id).Scan(&deactivatedAt, &result.UpdatedAt); err != nil {
		return ClusterAccessGrant{}, err
	}
	result.DeactivatedAt = &deactivatedAt
	return result, nil
}
