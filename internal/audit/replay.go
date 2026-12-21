package audit

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ReplayRequest selects a bounded set of retained outbox events and handlers.
type ReplayRequest struct {
	EventIDs  []int64
	OrgID     string
	EventType string
	After     time.Time
	Before    time.Time
	AfterID   int64
	Handlers  []string
	Limit     int
	All       bool
}

// ReplayResult reports replay work and intentionally skipped active claims.
type ReplayResult struct {
	Selected      int
	Requeued      int
	ActiveSkipped int
	Failed        int
}

func (r *ReplayResult) add(other ReplayResult) {
	r.Selected += other.Selected
	r.Requeued += other.Requeued
	r.ActiveSkipped += other.ActiveSkipped
	r.Failed += other.Failed
}

type replayEvent struct {
	id        int64
	eventType string
}

// Replay requeues one bounded selection without changing event identities.
func (w *Worker) Replay(ctx context.Context, request ReplayRequest) (ReplayResult, error) {
	result, _, err := w.replay(ctx, request)
	return result, err
}

// ReplayAll requeues all retained matching events in bounded batches.
func (w *Worker) ReplayAll(ctx context.Context, handlers []string, batch int) (ReplayResult, error) {
	if batch <= 0 {
		return ReplayResult{}, fmt.Errorf("outbox: replay batch must be positive")
	}
	var total ReplayResult
	request := ReplayRequest{Handlers: handlers, Limit: batch, All: true}
	for {
		result, lastID, err := w.replay(ctx, request)
		total.add(result)
		if err != nil {
			return total, err
		}
		// Selected counts matching handler pairs, not scanned outbox rows.
		// Continue to the durable end-of-selection so unmatched full pages
		// cannot hide later matching events.
		if lastID == 0 {
			return total, nil
		}
		request.AfterID = lastID
	}
}

func (w *Worker) replay(ctx context.Context, request ReplayRequest) (ReplayResult, int64, error) {
	var result ReplayResult
	if request.Limit <= 0 {
		return result, 0, fmt.Errorf("outbox: replay limit must be positive")
	}
	if !request.All && len(request.EventIDs) == 0 && request.OrgID == "" && request.EventType == "" && request.After.IsZero() && request.Before.IsZero() {
		return result, 0, fmt.Errorf("outbox: replay requires a bounded selector or explicit All")
	}
	handlers, err := w.replayHandlers(request.Handlers)
	if err != nil {
		return result, 0, err
	}
	events, err := w.selectReplayEvents(ctx, request)
	if err != nil {
		return result, 0, err
	}
	var lastID int64
	for _, event := range events {
		lastID = event.id
		if err := w.replayEvent(ctx, event, handlers, &result); err != nil {
			result.Failed++
			return result, lastID, err
		}
	}
	return result, lastID, nil
}

func (w *Worker) replayHandlers(names []string) ([]NamedHandler, error) {
	if len(names) == 0 {
		return w.handlers, nil
	}
	requested := map[string]bool{}
	for _, name := range names {
		requested[name] = true
	}
	var handlers []NamedHandler
	for _, handler := range w.handlers {
		if requested[handler.Name()] {
			handlers = append(handlers, handler)
			delete(requested, handler.Name())
		}
	}
	if len(requested) != 0 {
		return nil, fmt.Errorf("outbox: unknown replay handlers %v", requested)
	}
	return handlers, nil
}

func (w *Worker) selectReplayEvents(ctx context.Context, request ReplayRequest) ([]replayEvent, error) {
	where := []string{"1=1"}
	var args []any
	add := func(clause string, value any) {
		args = append(args, value)
		where = append(where, fmt.Sprintf(clause, len(args)))
	}
	if len(request.EventIDs) > 0 {
		add("id=ANY($%d::bigint[])", request.EventIDs)
	}
	if request.OrgID != "" {
		add("org_id=$%d", request.OrgID)
	}
	if request.EventType != "" {
		add("event_type=$%d", request.EventType)
	}
	if !request.After.IsZero() {
		add("occurred_at>=$%d", request.After)
	}
	if !request.Before.IsZero() {
		add("occurred_at<=$%d", request.Before)
	}
	if request.AfterID > 0 {
		add("id>$%d", request.AfterID)
	}
	args = append(args, request.Limit)
	rows, err := w.database.Pool.Query(ctx, `SELECT id,event_type FROM outbox
		WHERE `+strings.Join(where, " AND ")+` ORDER BY id LIMIT $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, fmt.Errorf("outbox: select replay: %w", err)
	}
	defer rows.Close()
	var events []replayEvent
	for rows.Next() {
		var event replayEvent
		if err := rows.Scan(&event.id, &event.eventType); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}

type replayMetric struct {
	handler string
	result  string
}

func (w *Worker) replayEvent(ctx context.Context, event replayEvent, handlers []NamedHandler, result *ReplayResult) error {
	var pending ReplayResult
	var metrics []replayMetric
	failedHandler := ""
	err := w.database.WithTx(ctx, func(tx pgx.Tx) error {
		var eventType string
		err := tx.QueryRow(ctx, `SELECT event_type FROM outbox WHERE id=$1 FOR UPDATE`, event.id).Scan(&eventType)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		for _, handler := range handlers {
			if !handler.handles(eventType) {
				continue
			}
			pending.Selected++
			tag, err := tx.Exec(ctx, `INSERT INTO outbox_deliveries (outbox_event_id,handler_name)
				VALUES($1,$2)
				ON CONFLICT (outbox_event_id,handler_name) DO UPDATE SET
				status='pending',attempts=0,next_attempt_at=now(),claim_token=NULL,leased_by=NULL,
				leased_at=NULL,lease_expires_at=NULL,last_error='',completed_at=NULL,updated_at=now()
				WHERE outbox_deliveries.status<>'claimed' OR outbox_deliveries.lease_expires_at<=now()`, event.id, handler.Name())
			if err != nil {
				failedHandler = handler.Name()
				return err
			}
			if tag.RowsAffected() == 0 {
				pending.ActiveSkipped++
				metrics = append(metrics, replayMetric{handler: handler.Name(), result: "active_skipped"})
				continue
			}
			pending.Requeued++
			metrics = append(metrics, replayMetric{handler: handler.Name(), result: "requeued"})
		}
		return nil
	})
	if err != nil {
		if failedHandler != "" {
			w.metrics.RecordReplay(context.WithoutCancel(ctx), failedHandler, "failed", 1)
		}
		return err
	}
	// WithTx has committed: only now make the event's counters and success
	// metrics externally visible. A later handler error cannot leak rolled-back
	// requeue counts into operator results or observability.
	result.add(pending)
	for _, metric := range metrics {
		w.metrics.RecordReplay(context.WithoutCancel(ctx), metric.handler, metric.result, 1)
	}
	return nil
}
