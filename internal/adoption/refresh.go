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
