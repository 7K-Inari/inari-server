package adoption

import (
	"context"
	"fmt"
	"time"
)

type RefreshState struct {
	LastAttemptAt   *time.Time
	LastSuccessAt   *time.Time
	SourceWatermark *time.Time
	CoverageStart   *time.Time
	RuleVersion     string
	LastErrorCode   string
	RepairPending   bool
}

func (s *Store) RefreshState(ctx context.Context) (RefreshState, error) {
	var state RefreshState
	err := s.database.Pool.QueryRow(ctx, `SELECT last_attempt_at,last_success_at,source_watermark,coverage_start,
		rule_version,last_error_code,repair_pending FROM adoption_refresh_state WHERE id=1`).Scan(
		&state.LastAttemptAt, &state.LastSuccessAt, &state.SourceWatermark, &state.CoverageStart,
		&state.RuleVersion, &state.LastErrorCode, &state.RepairPending)
	if err != nil {
		return RefreshState{}, fmt.Errorf("adoption: read refresh state: %w", err)
	}
	return state, nil
}

// PublishRefreshSuccess advances freshness only after rolling, feature, and
// daily rows are all published. It deliberately preserves a repair marker set
// by a late fact after the consistent Refresh transaction completed.
func (s *Store) PublishRefreshSuccess(ctx context.Context, asOf time.Time) error {
	if _, _, err := WindowBounds(asOf, Window24h); err != nil {
		return err
	}
	if _, err := s.database.Pool.Exec(ctx, `UPDATE adoption_refresh_state SET
		last_attempt_at=now(),last_success_at=now(),source_watermark=$1,rule_version=$2,
		last_error_code='',updated_at=now() WHERE id=1`, asOf.UTC(), RuleVersion); err != nil {
		return fmt.Errorf("adoption: publish successful refresh: %w", err)
	}
	return nil
}
