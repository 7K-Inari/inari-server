package adoption

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

type RetentionResult struct {
	Processed int
}

// PruneRetention removes one bounded batch per retention class. Exact cutoff
// boundaries are retained. RICE tables are deliberately absent.
func (s *Store) PruneRetention(ctx context.Context, now time.Time, batch int) (RetentionResult, error) {
	return s.PruneRetentionPolicy(ctx, now, batch, 35*24*time.Hour)
}

func (s *Store) PruneRetentionPolicy(ctx context.Context, now time.Time, batch int, detailRetention time.Duration) (RetentionResult, error) {
	now = now.UTC()
	if now.IsZero() || batch < 1 || batch > 500 || detailRetention < 35*24*time.Hour {
		return RetentionResult{}, fmt.Errorf("adoption: retention requires now, batch between 1 and 500, and at least 35 days of detail")
	}
	cutoff := now.Add(-detailRetention)
	detailCutoff := BucketStart(cutoff)
	monthCutoff := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -12, 0)
	result := RetentionResult{}
	err := s.database.WithTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('adoption-projection-maintenance'))`); err != nil {
			return fmt.Errorf("adoption: serialize projection maintenance: %w", err)
		}
		keys := []string{}
		rows, err := tx.Query(ctx, `SELECT bucket_key FROM adoption_activity_buckets
			WHERE bucket_start<$1 ORDER BY bucket_start,bucket_key LIMIT $2`, detailCutoff, batch)
		if err != nil {
			return err
		}
		for rows.Next() {
			var key string
			if err := rows.Scan(&key); err != nil {
				rows.Close()
				return err
			}
			keys = append(keys, key)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, window := range adoptionWindows {
			if err := expireBucketKeys(ctx, tx, window, keys); err != nil {
				return err
			}
		}
		if len(keys) > 0 {
			tag, err := tx.Exec(ctx, `DELETE FROM adoption_activity_buckets WHERE bucket_key=ANY($1)`, keys)
			if err != nil {
				return fmt.Errorf("adoption: prune transitioned bucket batch: %w", err)
			}
			result.Processed += int(tag.RowsAffected())
		}
		statements := []struct {
			sql  string
			args []any
		}{
			{`DELETE FROM adoption_activity_facts WHERE ctid IN (
				SELECT ctid FROM adoption_activity_facts WHERE occurred_at < $1 ORDER BY occurred_at,fact_key LIMIT $2)`, []any{detailCutoff, batch}},
			{`DELETE FROM adoption_event_receipts WHERE ctid IN (
				SELECT ctid FROM adoption_event_receipts WHERE received_at < $1 ORDER BY received_at,event_id LIMIT $2)`, []any{detailCutoff, batch}},
			{`DELETE FROM adoption_coverage_gaps WHERE ctid IN (
				SELECT ctid FROM adoption_coverage_gaps WHERE occurred_at < $1 ORDER BY occurred_at,gap_key LIMIT $2)`, []any{detailCutoff, batch}},
			{`DELETE FROM adoption_repair_windows WHERE ctid IN (
				SELECT ctid FROM adoption_repair_windows WHERE bucket_start < $1 ORDER BY bucket_start,scope,org_id LIMIT $2)`, []any{detailCutoff, batch}},
			{`DELETE FROM adoption_rolling_aggregates WHERE ctid IN (
				SELECT ctid FROM adoption_rolling_aggregates WHERE as_of < $1 ORDER BY as_of,org_id LIMIT $2)`, []any{detailCutoff, batch}},
			{`DELETE FROM adoption_feature_rolling WHERE ctid IN (
				SELECT ctid FROM adoption_feature_rolling WHERE as_of < $1 ORDER BY as_of,org_id LIMIT $2)`, []any{detailCutoff, batch}},
			{`DELETE FROM adoption_org_daily WHERE ctid IN (
				SELECT ctid FROM adoption_org_daily WHERE day < $1 ORDER BY day,org_id LIMIT $2)`, []any{monthCutoff, batch}},
			{`DELETE FROM adoption_feature_daily WHERE ctid IN (
				SELECT ctid FROM adoption_feature_daily WHERE day < $1 ORDER BY day,org_id LIMIT $2)`, []any{monthCutoff, batch}},
		}
		for _, statement := range statements {
			tag, err := tx.Exec(ctx, statement.sql, statement.args...)
			if err != nil {
				return fmt.Errorf("adoption: prune retention: %w", err)
			}
			result.Processed += int(tag.RowsAffected())
		}
		if _, err := tx.Exec(ctx, `UPDATE adoption_refresh_state SET
			detail_retention_floor=GREATEST(COALESCE(detail_retention_floor,$1),$1),updated_at=now() WHERE id=1`, detailCutoff); err != nil {
			return err
		}
		for _, table := range []string{"adoption_rolling_aggregates", "adoption_feature_rolling"} {
			if _, err := tx.Exec(ctx, `UPDATE `+table+` SET complete=FALSE WHERE
				(window_key='24h' AND as_of-interval '24 hours'<$1) OR
				(window_key='7d' AND as_of-interval '7 days'<$1) OR
				(window_key='30d' AND as_of-interval '30 days'<$1)`, detailCutoff); err != nil {
				return err
			}
		}
		return nil
	})
	return result, err
}
