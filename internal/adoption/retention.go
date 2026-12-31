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
		if _, err := tx.Exec(ctx, `LOCK TABLE adoption_activity_facts IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return fmt.Errorf("adoption: lock facts for retention: %w", err)
		}
		statements := []struct {
			sql  string
			args []any
		}{
			{`DELETE FROM adoption_window_members WHERE ctid IN (
				SELECT ctid FROM adoption_window_members LIMIT $1)`, []any{batch}},
			{`DELETE FROM adoption_activity_buckets WHERE ctid IN (
				SELECT ctid FROM adoption_activity_buckets WHERE bucket_start < $1 ORDER BY bucket_start,bucket_key LIMIT $2)`, []any{detailCutoff, batch}},
			{`DELETE FROM adoption_activity_facts WHERE ctid IN (
				SELECT ctid FROM adoption_activity_facts WHERE occurred_at < $1 ORDER BY occurred_at,fact_key LIMIT $2)`, []any{detailCutoff, batch}},
			{`DELETE FROM adoption_event_receipts WHERE ctid IN (
				SELECT ctid FROM adoption_event_receipts WHERE received_at < $1 ORDER BY received_at,event_id LIMIT $2)`, []any{cutoff, batch}},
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
		return nil
	})
	return result, err
}
