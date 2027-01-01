// Package audit provides the append-only audit store and the transactional
// outbox: every mutation writes business rows + audit row + outbox row in one
// TX. PostgreSQL per-handler workers claim outbox_deliveries with expiring
// leases and execute handlers outside claim transactions (ADR-0020). The
// outbox table stays the transactional write side and replay source of truth.
package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/types"
)

// Store appends audit events and outbox rows. Implementations must accept a
// db.Querier so callers can write inside an open transaction.
type Store struct{}

func NewStore() *Store { return &Store{} }

// Record appends an audit event via q (pool or in-flight TX).
func (s *Store) Record(ctx context.Context, q db.Querier, ev *types.AuditEvent) error {
	const sql = `INSERT INTO audit_events (org_id, actor, actor_class, impersonator, action, object_type, object_id, payload)
	             VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id, created_at`
	ev.ActorClass = authenticatedActorClass(ctx, ev)
	var impersonator *string
	if ev.Impersonator != "" {
		impersonator = &ev.Impersonator
	}
	return q.QueryRow(ctx, sql, ev.OrgID, ev.Actor, ev.ActorClass, impersonator, ev.Action, ev.ObjectType, ev.ObjectID, ev.Payload).
		Scan(&ev.ID, &ev.CreatedAt)
}

func authenticatedActorClass(ctx context.Context, ev *types.AuditEvent) types.ActorClass {
	if ev.ActorClass == types.ActorClassHuman || ev.ActorClass == types.ActorClassMachine || ev.ActorClass == types.ActorClassUnknown {
		return ev.ActorClass
	}
	if ev.Impersonator != "" {
		return types.ActorClassMachine
	}
	identity := authn.IdentityFromContext(ctx)
	if identity != nil {
		if identity.ActorClass == types.ActorClassHuman &&
			(ev.Actor == identity.Subject || ev.Actor == "user:"+identity.Subject) {
			return types.ActorClassHuman
		}
		if identity.ActorClass == types.ActorClassMachine {
			return types.ActorClassMachine
		}
		return types.ActorClassUnknown
	}
	for _, prefix := range []string{"system:", "agent:"} {
		if strings.HasPrefix(ev.Actor, prefix) {
			return types.ActorClassMachine
		}
	}
	return types.ActorClassUnknown
}

// List returns audit events for an org, newest first.
func (s *Store) List(ctx context.Context, q db.Querier, orgID string, limit int) ([]types.AuditEvent, error) {
	return s.ListFiltered(ctx, q, orgID, EventFilter{Limit: limit})
}

// EventCursor identifies the last row returned by a newest-first audit page.
// UUID ascending breaks ties within one created_at timestamp.
type EventCursor struct {
	CreatedAt time.Time
	ID        string
}

// EventPage is one bounded audit page. Next is nil when no further row exists.
type EventPage struct {
	Events []types.AuditEvent
	Next   *EventCursor
}

// EventFilter narrows an audit listing; empty fields match everything.
// From/To are RFC3339 bounds on created_at (inclusive). CursorCreatedAt and
// CursorID continue strictly after the supplied row in created_at DESC, id ASC
// order. The API validates and binds cursors before constructing this filter.
type EventFilter struct {
	Action          string
	Actor           string
	ObjectType      string
	From            string
	To              string
	Limit           int
	CursorCreatedAt string
	CursorID        string
}

// ListFiltered returns audit events for an org matching f, newest first.
func (s *Store) ListFiltered(ctx context.Context, q db.Querier, orgID string, f EventFilter) ([]types.AuditEvent, error) {
	page, err := s.ListFilteredPage(ctx, q, orgID, f)
	if err != nil {
		return nil, err
	}
	return page.Events, nil
}

// ListFilteredPage returns one deterministic audit page and a continuation when
// another row exists. The limit+1 probe avoids empty trailing pages.
func (s *Store) ListFilteredPage(ctx context.Context, q db.Querier, orgID string, f EventFilter) (EventPage, error) {
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	const sql = `SELECT id, org_id, actor, actor_class, COALESCE(impersonator,''), action, object_type, object_id, payload, created_at
	             FROM audit_events
	             WHERE org_id = $1
	               AND ($2 = '' OR action = $2)
	               AND ($3 = '' OR actor = $3)
	               AND ($4 = '' OR object_type = $4)
	               AND ($5 = '' OR created_at >= $5::timestamptz)
	               AND ($6 = '' OR created_at <= $6::timestamptz)
	               AND ($7 = '' OR created_at < NULLIF($7, '')::timestamptz
	                    OR (created_at = NULLIF($7, '')::timestamptz AND id > NULLIF($8, '')::uuid))
	             ORDER BY created_at DESC, id ASC LIMIT $9`
	rows, err := q.Query(ctx, sql, orgID, f.Action, f.Actor, f.ObjectType, f.From, f.To, f.CursorCreatedAt, f.CursorID, limit+1)
	if err != nil {
		return EventPage{}, fmt.Errorf("audit: list: %w", err)
	}
	defer rows.Close()
	out := make([]types.AuditEvent, 0, limit+1)
	for rows.Next() {
		var ev types.AuditEvent
		if err := rows.Scan(&ev.ID, &ev.OrgID, &ev.Actor, &ev.ActorClass, &ev.Impersonator, &ev.Action, &ev.ObjectType, &ev.ObjectID, &ev.Payload, &ev.CreatedAt); err != nil {
			return EventPage{}, err
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return EventPage{}, err
	}
	page := EventPage{Events: out}
	if len(out) > limit {
		page.Events = out[:limit]
		last := page.Events[len(page.Events)-1]
		page.Next = &EventCursor{CreatedAt: last.CreatedAt, ID: last.ID}
	}
	return page, nil
}

// AppendOutbox writes an outbox row inside the same TX as the mutation.
func AppendOutbox(ctx context.Context, q db.Querier, orgID, eventType string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("outbox: marshal: %w", err)
	}
	const sql = `INSERT INTO outbox (org_id, event_type, payload) VALUES ($1,$2,$3)`
	_, err = q.Exec(ctx, sql, orgID, eventType, raw)
	return err
}

// Handler processes one outbox event.
type Handler interface {
	EventTypes() []string
	Handle(ctx context.Context, ev *types.OutboxEvent) error
}

// HandlerFunc adapts a function to Handler for a fixed set of event types.
type HandlerFunc struct {
	Types []string
	Fn    func(ctx context.Context, ev *types.OutboxEvent) error
}

func (h HandlerFunc) EventTypes() []string { return h.Types }
func (h HandlerFunc) Handle(ctx context.Context, ev *types.OutboxEvent) error {
	return h.Fn(ctx, ev)
}

// Publisher is the narrow seam for a future external event relay. PostgreSQL
// worker delivery does not call Publisher and has no broker fallback.
type Publisher interface {
	Publish(ctx context.Context, ev *types.OutboxEvent) error
}
