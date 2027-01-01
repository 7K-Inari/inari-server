package adoption

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type RefreshState struct {
	LastAttemptAt        *time.Time
	LastSuccessAt        *time.Time
	SourceWatermark      *time.Time
	CoverageStart        *time.Time
	DetailRetentionFloor *time.Time
	RuleVersion          string
	LastErrorCode        string
	RepairPending        bool
	FactGeneration       uint64
}

var ErrRefreshGenerationChanged = errors.New("adoption: closed-window facts changed during refresh publication")

func (s *Store) RefreshState(ctx context.Context) (RefreshState, error) {
	var state RefreshState
	err := s.database.Pool.QueryRow(ctx, `SELECT last_attempt_at,last_success_at,source_watermark,coverage_start,detail_retention_floor,
		rule_version,last_error_code,repair_pending,fact_generation FROM adoption_refresh_state WHERE id=1`).Scan(
		&state.LastAttemptAt, &state.LastSuccessAt, &state.SourceWatermark, &state.CoverageStart, &state.DetailRetentionFloor,
		&state.RuleVersion, &state.LastErrorCode, &state.RepairPending, &state.FactGeneration)
	if err != nil {
		return RefreshState{}, fmt.Errorf("adoption: read refresh state: %w", err)
	}
	return state, nil
}

// PublishRefreshSuccess advances freshness only after all dependent rows are
// published. Concurrent open-bucket facts are deliberately ignored; concurrent
// facts in the closed asOf window create scoped repairs and block publication.
func (s *Store) PublishRefreshSuccess(ctx context.Context, asOf time.Time, generation uint64) error {
	if _, _, err := WindowBounds(asOf, Window24h); err != nil {
		return err
	}
	generationChanged := false
	err := s.database.WithTx(ctx, func(tx pgx.Tx) error {
		var changed bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM adoption_activity_buckets
			WHERE last_generation>$1 AND bucket_start<$2)`, generation, asOf.UTC()).Scan(&changed); err != nil {
			return err
		}
		if changed {
			if _, err := tx.Exec(ctx, `WITH affected AS (
				SELECT DISTINCT org_id,bucket_start,last_generation FROM adoption_activity_buckets
				WHERE last_generation>$1 AND bucket_start<$2
			), scopes(scope,org_id) AS (
				SELECT 'organization',org_id FROM affected UNION ALL SELECT 'instance','' FROM affected
			), windows(window_key) AS (VALUES ('24h'),('7d'),('30d'))
			INSERT INTO adoption_repair_windows
				(scope,org_id,window_key,bucket_start,fact_generation,rule_version)
			SELECT scopes.scope,scopes.org_id,windows.window_key,affected.bucket_start,affected.last_generation,$3
			FROM affected JOIN scopes ON scopes.org_id=affected.org_id OR scopes.scope='instance'
			CROSS JOIN windows ON CONFLICT (scope,org_id,window_key,bucket_start,rule_version) DO NOTHING`, generation, asOf.UTC(), RuleVersion); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE adoption_refresh_state SET last_attempt_at=now(),
				last_error_code='repair_pending',repair_pending=TRUE,updated_at=now() WHERE id=1`); err != nil {
				return err
			}
			generationChanged = true
			return nil
		}
		if _, err := tx.Exec(ctx, `DELETE FROM adoption_repair_windows WHERE fact_generation <= $1`, generation); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE adoption_refresh_state SET
			last_attempt_at=now(),last_success_at=now(),source_watermark=$1,rule_version=$2,last_error_code='',
			repair_pending=EXISTS(SELECT 1 FROM adoption_repair_windows),updated_at=now() WHERE id=1`, asOf.UTC(), RuleVersion); err != nil {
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

// PublishRefreshFailure records an unsuccessful attempt without replacing the
// last good watermark or successful refresh timestamp.
func (s *Store) PublishRefreshFailure(ctx context.Context, code string) error {
	code = strings.TrimSpace(code)
	if code == "" {
		code = "refresh_failed"
	}
	if len(code) > 128 {
		code = code[:128]
	}
	_, err := s.database.Pool.Exec(ctx, `UPDATE adoption_refresh_state SET
		last_attempt_at=now(),last_error_code=$1,updated_at=now() WHERE id=1`, code)
	if err != nil {
		return fmt.Errorf("adoption: publish refresh failure: %w", err)
	}
	return nil
}

// RecordCoverageGap records a bounded, de-identified hole in activity coverage.
// Affected overlapping windows remain unknown until the gap expires naturally.
func (s *Store) RecordCoverageGap(ctx context.Context, key, orgID string, occurredAt time.Time, reason string) error {
	if key == "" || orgID == "" || occurredAt.IsZero() || (reason != "actor_class_unknown" && reason != "activity_recording_failed") {
		return fmt.Errorf("adoption: invalid coverage gap")
	}
	_, err := s.database.Pool.Exec(ctx, `INSERT INTO adoption_coverage_gaps (gap_key,org_id,occurred_at,reason)
		VALUES ($1,$2,$3,$4) ON CONFLICT (gap_key) DO NOTHING`, key, orgID, occurredAt.UTC(), reason)
	if err != nil {
		return fmt.Errorf("adoption: record coverage gap: %w", err)
	}
	return nil
}

func (s *Store) CoverageGapReason(ctx context.Context, scope, orgID string, start, end time.Time) (string, error) {
	var reason string
	err := s.database.Pool.QueryRow(ctx, `SELECT reason FROM adoption_coverage_gaps
		WHERE occurred_at >= $3 AND occurred_at < $4 AND ($1='instance' OR org_id=$2)
		ORDER BY occurred_at,gap_key LIMIT 1`, scope, orgID, start.UTC(), end.UTC()).Scan(&reason)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("adoption: read coverage gaps: %w", err)
	}
	return reason, nil
}

func (s *Store) RepairPendingFor(ctx context.Context, scope, orgID string, window Window) (bool, error) {
	var pending bool
	err := s.database.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM adoption_repair_windows
		WHERE scope=$1 AND org_id=$2 AND window_key=$3 AND rule_version=$4)`, scope, orgID, string(window), RuleVersion).Scan(&pending)
	if err != nil {
		return false, fmt.Errorf("adoption: read scoped repair state: %w", err)
	}
	return pending, nil
}
