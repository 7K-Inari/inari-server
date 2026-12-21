package audit

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// RetentionPolicy bounds one atomic outbox/delivery cleanup pass.
type RetentionPolicy struct {
	Before time.Time
	Batch  int
}

// RetentionResult reports deleted history and preserved nonterminal events.
type RetentionResult struct {
	Deleted       int
	SkippedActive int
}

// Prune deletes old, fully terminal outbox history and cascaded delivery state.
func (w *Worker) Prune(ctx context.Context, policy RetentionPolicy) (RetentionResult, error) {
	var result RetentionResult
	if policy.Before.IsZero() || policy.Batch <= 0 {
		return result, fmt.Errorf("outbox: retention cutoff and positive batch are required")
	}
	for _, handler := range w.handlers {
		if err := w.provision(ctx, handler); err != nil {
			return result, err
		}
	}
	// Filter nonterminal rows before applying the batch bound. Otherwise the
	// same oldest active page would be selected forever and starve all later
	// terminal history. pruneEvent rechecks eligibility under the outbox lock.
	rows, err := w.database.Pool.Query(ctx, `SELECT o.id,o.event_type FROM outbox o
		WHERE o.occurred_at<$1 AND NOT EXISTS (
			SELECT 1 FROM outbox_deliveries d
			WHERE d.outbox_event_id=o.id AND d.status NOT IN ('delivered','dead_letter')
		) ORDER BY o.id LIMIT $2`, policy.Before, policy.Batch)
	if err != nil {
		return result, fmt.Errorf("outbox: select retention: %w", err)
	}
	var events []replayEvent
	for rows.Next() {
		var event replayEvent
		if err := rows.Scan(&event.id, &event.eventType); err != nil {
			rows.Close()
			return result, err
		}
		events = append(events, event)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return result, err
	}
	for _, event := range events {
		deleted, err := w.pruneEvent(ctx, event)
		if err != nil {
			return result, err
		}
		if deleted {
			result.Deleted++
		} else {
			result.SkippedActive++
		}
	}
	w.metrics.RecordRetention(ctx, "deleted", result.Deleted)
	w.metrics.RecordRetention(ctx, "skipped_active", result.SkippedActive)
	return result, nil
}

func (w *Worker) pruneEvent(ctx context.Context, event replayEvent) (bool, error) {
	deleted := false
	err := w.database.WithTx(ctx, func(tx pgx.Tx) error {
		var eventType string
		err := tx.QueryRow(ctx, `SELECT event_type FROM outbox WHERE id=$1 FOR UPDATE`, event.id).Scan(&eventType)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var active int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM outbox_deliveries
			WHERE outbox_event_id=$1 AND status NOT IN ('delivered','dead_letter')`, event.id).Scan(&active); err != nil {
			return err
		}
		if active != 0 {
			return nil
		}
		for _, handler := range w.handlers {
			if !handler.handles(eventType) {
				continue
			}
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM outbox_deliveries
				WHERE outbox_event_id=$1 AND handler_name=$2)`, event.id, handler.Name()).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return nil
			}
		}
		tag, err := tx.Exec(ctx, `DELETE FROM outbox WHERE id=$1`, event.id)
		if err != nil {
			return err
		}
		deleted = tag.RowsAffected() == 1
		return nil
	})
	return deleted, err
}
