package tenancy

import (
	"context"
	"errors"
	"time"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/jackc/pgx/v5"
)

// KeycloakLifecycleIntent is a durable external deletion tombstone.
type KeycloakLifecycleIntent struct {
	ID                 string
	Kind               string
	OrgID              string
	SubjectID          string
	ResourcePath       string
	ExpectedResourceID string
	ClaimToken         string
	Attempts           int
}

func (s *Store) CreateDeleteGroupIntent(ctx context.Context, q db.Querier, intent *KeycloakLifecycleIntent) error {
	if intent == nil || intent.OrgID == "" || intent.SubjectID == "" || intent.ResourcePath == "" {
		return errors.New("tenancy: incomplete delete-group intent")
	}
	return q.QueryRow(ctx, `INSERT INTO keycloak_lifecycle_intents
		(kind,org_id,subject_id,resource_path,expected_resource_id,payload)
		VALUES ('delete_group',$1,$2,$3,$4,'{}')
		ON CONFLICT (kind,subject_id) DO UPDATE SET
		  org_id=EXCLUDED.org_id,resource_path=EXCLUDED.resource_path,
		  expected_resource_id=EXCLUDED.expected_resource_id,payload='{}',
		  state='pending',attempts=0,next_attempt_at=now(),claim_token=NULL,
		  leased_by=NULL,lease_expires_at=NULL,last_error='',created_at=now(),
		  updated_at=now(),completed_at=NULL
		WHERE keycloak_lifecycle_intents.state='completed'
		RETURNING id`,
		intent.OrgID, intent.SubjectID, intent.ResourcePath, intent.ExpectedResourceID).Scan(&intent.ID)
}

func (s *Store) HasPendingGroupIntent(ctx context.Context, q db.Querier, path string) (bool, error) {
	var pending bool
	err := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM keycloak_lifecycle_intents
		WHERE kind='delete_group' AND resource_path=$1 AND state<>'completed')`, path).Scan(&pending)
	return pending, err
}

// HasCompletedGroupIntentForResource reports whether a resolved group
// generation was already deleted. Creation must retry instead of committing a
// projection for that stale generation.
func (s *Store) HasCompletedGroupIntentForResource(ctx context.Context, q db.Querier, path, resourceID string) (bool, error) {
	if resourceID == "" {
		return false, errors.New("tenancy: resolved group id is empty")
	}
	var completed bool
	err := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM keycloak_lifecycle_intents
		WHERE kind='delete_group' AND resource_path=$1 AND state='completed' AND expected_resource_id=$2)`, path, resourceID).Scan(&completed)
	return completed, err
}

func (s *Store) ClaimNextKeycloakIntent(ctx context.Context, database *db.DB, owner string, lease time.Duration) (*KeycloakLifecycleIntent, error) {
	if database == nil || owner == "" || lease <= 0 {
		return nil, errors.New("tenancy: intent owner and positive lease are required")
	}
	var intent *KeycloakLifecycleIntent
	err := database.WithTx(ctx, func(tx pgx.Tx) error {
		var candidate KeycloakLifecycleIntent
		err := tx.QueryRow(ctx, `SELECT id,kind,org_id,subject_id,resource_path,expected_resource_id
			FROM keycloak_lifecycle_intents
			WHERE next_attempt_at<=now()
			  AND (state='pending' OR (state='claimed' AND lease_expires_at<=now()))
			ORDER BY next_attempt_at,id LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(
			&candidate.ID, &candidate.Kind, &candidate.OrgID, &candidate.SubjectID, &candidate.ResourcePath, &candidate.ExpectedResourceID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `UPDATE keycloak_lifecycle_intents
			SET state='claimed',claim_token=gen_random_uuid(),leased_by=$2,
				lease_expires_at=now()+$3::bigint*interval '1 microsecond',
				attempts=attempts+1,updated_at=now()
			WHERE id=$1 RETURNING claim_token,attempts`, candidate.ID, owner, lease.Microseconds()).Scan(&candidate.ClaimToken, &candidate.Attempts); err != nil {
			return err
		}
		intent = &candidate
		return nil
	})
	return intent, err
}

func (s *Store) CompleteKeycloakIntent(ctx context.Context, q db.Querier, id, claimToken string) (bool, error) {
	tag, err := q.Exec(ctx, `UPDATE keycloak_lifecycle_intents
		SET state='completed',completed_at=now(),updated_at=now(),claim_token=NULL,leased_by=NULL,lease_expires_at=NULL,last_error=''
		WHERE id=$1 AND claim_token=$2 AND state='claimed'`, id, claimToken)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (s *Store) FailKeycloakIntent(ctx context.Context, q db.Querier, id, claimToken, message string, nextAttempt time.Time) error {
	if len(message) > 8192 {
		message = message[:8192]
	}
	_, err := q.Exec(ctx, `UPDATE keycloak_lifecycle_intents
		SET state='pending',next_attempt_at=$3,last_error=$4,updated_at=now(),claim_token=NULL,leased_by=NULL,lease_expires_at=NULL
		WHERE id=$1 AND claim_token=$2 AND state='claimed'`, id, claimToken, nextAttempt, message)
	return err
}

// PruneCompletedIntents deletes only completed intents older than the cutoff.
func (s *Store) PruneCompletedIntents(ctx context.Context, q db.Querier, before time.Time, batch int) (int, error) {
	if before.IsZero() || batch <= 0 || batch > 500 {
		return 0, errors.New("tenancy: intent cutoff and batch between 1 and 500 are required")
	}
	tag, err := q.Exec(ctx, `DELETE FROM keycloak_lifecycle_intents WHERE id IN (
		SELECT id FROM keycloak_lifecycle_intents
		WHERE state='completed' AND completed_at<$1 ORDER BY completed_at,id LIMIT $2)`, before, batch)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}
