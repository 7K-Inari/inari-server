package adoption

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

type RefreshState struct {
	LastAttemptAt   *time.Time
	LastSuccessAt   *time.Time
	SourceWatermark *time.Time
	CoverageStart   *time.Time
	RuleVersion     string
	LastErrorCode   string
	RepairPending   bool
	FactGeneration  uint64
}

var ErrRefreshGenerationChanged = errors.New("adoption: facts changed during refresh publication")

func (s *Store) RefreshState(ctx context.Context) (RefreshState, error) {
	var state RefreshState
	err := s.database.Pool.QueryRow(ctx, `SELECT last_attempt_at,last_success_at,source_watermark,coverage_start,
		rule_version,last_error_code,repair_pending,fact_generation FROM adoption_refresh_state WHERE id=1`).Scan(
		&state.LastAttemptAt, &state.LastSuccessAt, &state.SourceWatermark, &state.CoverageStart,
		&state.RuleVersion, &state.LastErrorCode, &state.RepairPending, &state.FactGeneration)
	if err != nil {
		return RefreshState{}, fmt.Errorf("adoption: read refresh state: %w", err)
	}
	return state, nil
}

// PublishRefreshSuccess advances freshness only after all dependent rows are
// published and no fact was added since the consistent Refresh transaction.
func (s *Store) PublishRefreshSuccess(ctx context.Context, asOf time.Time, generation uint64) error {
	if _, _, err := WindowBounds(asOf, Window24h); err != nil {
		return err
	}
	generationChanged := false
	err := s.database.WithTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `LOCK TABLE adoption_activity_facts IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return fmt.Errorf("adoption: lock facts for publication: %w", err)
		}
		var current uint64
		if err := tx.QueryRow(ctx, `SELECT fact_generation FROM adoption_refresh_state WHERE id=1`).Scan(&current); err != nil {
			return err
		}
		if current != generation {
			if _, err := tx.Exec(ctx, `UPDATE adoption_refresh_state SET last_attempt_at=now(),
				last_error_code='repair_pending',repair_pending=TRUE,updated_at=now() WHERE id=1`); err != nil {
				return err
			}
			generationChanged = true
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE adoption_refresh_state SET
			last_attempt_at=now(),last_success_at=now(),source_watermark=$1,rule_version=$2,
			last_error_code='',repair_pending=FALSE,updated_at=now() WHERE id=1`, asOf.UTC(), RuleVersion); err != nil {
			return fmt.Errorf("adoption: publish successful refresh: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if generationChanged {
		return ErrRefreshGenerationChanged
	}
	return nil
}
