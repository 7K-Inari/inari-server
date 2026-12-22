package verification

import (
	"context"
	"errors"
	"time"

	"github.com/7K-Inari/inari-server/internal/db"
)

// PruneHistory deletes one bounded batch of expired observability results and
// terminal runs excluded by their exact policy revision's age/history limits.
// Pending runs and desired policies, grants, and suite releases are preserved.
func (s *Store) PruneHistory(ctx context.Context, q db.Querier, now time.Time, batch int) (int, error) {
	if now.IsZero() || batch <= 0 || batch > 500 {
		return 0, errors.New("verification: retention time and batch between 1 and 500 are required")
	}
	processed := 0
	tag, err := q.Exec(ctx, `DELETE FROM observability_verification_results WHERE (companion_id,generation,run_id,attempt,suite_digest) IN (
		SELECT companion_id,generation,run_id,attempt,suite_digest FROM observability_verification_results
		WHERE expires_at <= $1 ORDER BY expires_at,received_at,run_id LIMIT $2)`, now, batch)
	if err != nil {
		return 0, err
	}
	processed += int(tag.RowsAffected())
	tag, err = q.Exec(ctx, `WITH ranked AS (
		SELECT r.id, r.created_at, r.updated_at, r.status,
			(p.policy_spec->'retention'->>'resultDays')::int AS result_days,
			(p.policy_spec->'retention'->>'successfulHistory')::int AS successful_history,
			(p.policy_spec->'retention'->>'failedHistory')::int AS failed_history,
			row_number() OVER (
				PARTITION BY r.org_id,r.instance_id,r.profile,r.status
				ORDER BY r.created_at DESC,r.id DESC) AS history_rank
		FROM verification_runs r
		JOIN verification_policies p
		  ON p.org_id=r.org_id AND p.instance_id=r.instance_id AND p.policy_revision=r.policy_revision
		WHERE r.status IN ('passed','failed')
	), candidates AS (
		SELECT id,created_at FROM ranked
		WHERE updated_at < $2::timestamptz - result_days * interval '1 day'
		   OR history_rank > CASE WHEN status='passed' THEN successful_history ELSE failed_history END
		ORDER BY created_at,id LIMIT $1
	)
	DELETE FROM verification_runs WHERE id IN (SELECT id FROM candidates)`, batch, now)
	if err != nil {
		return processed, err
	}
	processed += int(tag.RowsAffected())
	return processed, nil
}
