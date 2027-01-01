package audit

import (
	"context"
	"errors"
	"time"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/jackc/pgx/v5"
)

// PruneAuditRetention archives one bounded batch of old hot rows before
// deleting them, then prunes one bounded batch beyond the independent archive
// cutoff. The append-only bypass remains confined to the hot transaction.
func (s *Store) PruneAuditRetention(ctx context.Context, database *db.DB, hotBefore, archiveBefore time.Time, batch int) (int, error) {
	if database == nil || hotBefore.IsZero() || archiveBefore.IsZero() || batch <= 0 || batch > 500 {
		return 0, errors.New("audit: database, hot/archive cutoffs, and batch between 1 and 500 are required")
	}
	processed := 0
	if err := database.WithTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL audit.allow_delete = 'on'`); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `WITH candidates AS (
			SELECT id,org_id,actor,actor_class,impersonator,action,object_type,object_id,payload,created_at
			FROM audit_events WHERE created_at < $1::timestamptz ORDER BY created_at,id LIMIT $2
		), archived AS (
			INSERT INTO audit_archive (id,org_id,actor,actor_class,impersonator,action,object_type,object_id,payload,created_at,archived_at)
			SELECT id,org_id,actor,actor_class,impersonator,action,object_type,object_id,payload,created_at,now()
			FROM candidates ON CONFLICT (id) DO NOTHING
		)
		DELETE FROM audit_events WHERE id IN (SELECT id FROM candidates)`, hotBefore, batch)
		if err != nil {
			return err
		}
		processed = int(tag.RowsAffected())
		return nil
	}); err != nil {
		return 0, err
	}
	tag, err := database.Pool.Exec(ctx, `DELETE FROM audit_archive WHERE (archived_at,id) IN (
		SELECT archived_at,id FROM audit_archive WHERE archived_at < $1 ORDER BY archived_at,id LIMIT $2)`, archiveBefore, batch)
	if err != nil {
		return processed, err
	}
	processed += int(tag.RowsAffected())
	return processed, nil
}
