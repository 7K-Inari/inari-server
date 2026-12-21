package audit

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/types"
)

// Claim is one token-fenced handler delivery lease.
type Claim struct {
	Event          types.OutboxEvent
	HandlerName    string
	Token          string
	Attempts       int
	Recovered      bool
	LeaseExpiresAt time.Time
}

// BacklogSnapshot is a point-in-time view of one handler's delivery state.
type BacklogSnapshot struct {
	Backlog              int64
	DeadLetters          int64
	OldestUndeliveredAge time.Duration
}

// DeliveryStore owns short PostgreSQL provisioning, claim, renewal and outcome transactions.
type DeliveryStore struct {
	database *db.DB
}

func NewDeliveryStore(database *db.DB) *DeliveryStore {
	return &DeliveryStore{database: database}
}

// Provision inserts missing event/handler pairs without resetting existing state.
// The anti-join deliberately avoids an unsafe BIGSERIAL commit-order high-water mark.
func (s *DeliveryStore) Provision(ctx context.Context, handler string, eventTypes []string, batch int) (int, error) {
	if batch <= 0 {
		return 0, fmt.Errorf("outbox: provision batch must be positive")
	}
	if len(eventTypes) == 0 {
		return 0, fmt.Errorf("outbox: handler %q has no event types", handler)
	}
	tag, err := s.database.Pool.Exec(ctx, `INSERT INTO outbox_deliveries (outbox_event_id,handler_name)
		SELECT o.id,$1 FROM outbox o
		WHERE o.event_type=ANY($2::text[])
		  AND NOT EXISTS (SELECT 1 FROM outbox_deliveries d
		                  WHERE d.outbox_event_id=o.id AND d.handler_name=$1)
		ORDER BY o.id LIMIT $3
		ON CONFLICT DO NOTHING`, handler, eventTypes, batch)
	if err != nil {
		return 0, fmt.Errorf("outbox: provision %s: %w", handler, err)
	}
	return int(tag.RowsAffected()), nil
}

// Claim atomically recovers expired claims and leases eligible rows in one short transaction.
func (s *DeliveryStore) Claim(ctx context.Context, handler, leasedBy string, batch int, lease time.Duration) ([]Claim, error) {
	if batch <= 0 || lease <= 0 {
		return nil, fmt.Errorf("outbox: claim batch and lease must be positive")
	}
	rows, err := s.database.Pool.Query(ctx, `WITH candidates AS (
		SELECT d.outbox_event_id,d.handler_name,(d.status='claimed') AS was_claimed
		FROM outbox_deliveries d
		JOIN outbox o ON o.id=d.outbox_event_id
		WHERE d.handler_name=$1 AND (
			(d.status IN ('pending','retry') AND d.next_attempt_at<=now())
			OR (d.status='claimed' AND d.lease_expires_at<=now())
		)
		ORDER BY d.outbox_event_id
		FOR UPDATE OF d,o SKIP LOCKED
		LIMIT $2
	), claimed AS (
		UPDATE outbox_deliveries d
		SET status='claimed',attempts=d.attempts+1,claim_token=gen_random_uuid(),
		    leased_by=$3,leased_at=now(),lease_expires_at=now()+($4*interval '1 second'),
		    completed_at=NULL,updated_at=now()
		FROM candidates c
		WHERE d.outbox_event_id=c.outbox_event_id AND d.handler_name=c.handler_name
		RETURNING d.outbox_event_id,d.handler_name,d.attempts,d.claim_token,d.lease_expires_at,c.was_claimed
	)
	SELECT c.outbox_event_id,c.handler_name,c.attempts,c.claim_token,c.lease_expires_at,c.was_claimed,
	       o.org_id,o.event_type,o.payload,o.occurred_at
	FROM claimed c JOIN outbox o ON o.id=c.outbox_event_id
	ORDER BY c.outbox_event_id`, handler, batch, leasedBy, lease.Seconds())
	if err != nil {
		return nil, fmt.Errorf("outbox: claim %s: %w", handler, err)
	}
	defer rows.Close()
	var claims []Claim
	for rows.Next() {
		var claim Claim
		var token uuid.UUID
		if err := rows.Scan(&claim.Event.ID, &claim.HandlerName, &claim.Attempts, &token,
			&claim.LeaseExpiresAt, &claim.Recovered, &claim.Event.OrgID, &claim.Event.EventType,
			&claim.Event.Payload, &claim.Event.OccurredAt); err != nil {
			return nil, fmt.Errorf("outbox: scan claim %s: %w", handler, err)
		}
		claim.Token = token.String()
		claims = append(claims, claim)
	}
	return claims, rows.Err()
}

// Renew extends only still-valid claims and returns the tokens that were renewed.
func (s *DeliveryStore) Renew(ctx context.Context, claims []Claim, lease time.Duration) (map[string]bool, error) {
	renewed := map[string]bool{}
	if len(claims) == 0 {
		return renewed, nil
	}
	if lease <= 0 {
		return renewed, fmt.Errorf("outbox: renewal lease must be positive")
	}
	ids := make([]int64, 0, len(claims))
	handlers := make([]string, 0, len(claims))
	tokens := make([]string, 0, len(claims))
	for _, claim := range claims {
		ids = append(ids, claim.Event.ID)
		handlers = append(handlers, claim.HandlerName)
		tokens = append(tokens, claim.Token)
	}
	rows, err := s.database.Pool.Query(ctx, `UPDATE outbox_deliveries d
		SET lease_expires_at=now()+($4*interval '1 second'),updated_at=now()
		FROM unnest($1::bigint[],$2::text[],$3::text[]) AS c(event_id,handler,token)
		WHERE d.outbox_event_id=c.event_id AND d.handler_name=c.handler
		  AND d.claim_token=c.token::uuid AND d.status='claimed' AND d.lease_expires_at>now()
		RETURNING d.claim_token`, ids, handlers, tokens, lease.Seconds())
	if err != nil {
		return renewed, fmt.Errorf("outbox: renew claims: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var token uuid.UUID
		if err := rows.Scan(&token); err != nil {
			return renewed, err
		}
		renewed[token.String()] = true
	}
	return renewed, rows.Err()
}

// Complete records a short token- and expiry-fenced outcome transaction.
func (s *DeliveryStore) Complete(ctx context.Context, claim Claim, outcome DeliveryOutcome, lastError string, nextAttempt time.Time) (bool, error) {
	if outcome != OutcomeDelivered && outcome != OutcomeRetry && outcome != OutcomeDeadLetter {
		return false, fmt.Errorf("outbox: invalid outcome %q", outcome)
	}
	if nextAttempt.IsZero() {
		nextAttempt = time.Now()
	}
	completed := outcome == OutcomeDelivered || outcome == OutcomeDeadLetter
	tag, err := s.database.Pool.Exec(ctx, `UPDATE outbox_deliveries
		SET status=$4,last_error=$5,next_attempt_at=$6,
		    completed_at=CASE WHEN $7 THEN now() ELSE NULL END,
		    claim_token=NULL,leased_by=NULL,leased_at=NULL,lease_expires_at=NULL,updated_at=now()
		WHERE outbox_event_id=$1 AND handler_name=$2 AND claim_token=$3::uuid
		  AND status='claimed' AND lease_expires_at>now()`,
		claim.Event.ID, claim.HandlerName, claim.Token, string(outcome), lastError, nextAttempt, completed)
	if err != nil {
		return false, fmt.Errorf("outbox: complete %s/%d: %w", claim.HandlerName, claim.Event.ID, err)
	}
	return tag.RowsAffected() == 1, nil
}

func (s *DeliveryStore) Snapshot(ctx context.Context, handler string) (BacklogSnapshot, error) {
	var snapshot BacklogSnapshot
	var oldestSeconds float64
	if err := s.database.Pool.QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE d.status IN ('pending','retry','claimed')),
		count(*) FILTER (WHERE d.status='dead_letter'),
		COALESCE(extract(epoch FROM now()-min(o.occurred_at) FILTER (WHERE d.status IN ('pending','retry','claimed'))),0)
		FROM outbox_deliveries d JOIN outbox o ON o.id=d.outbox_event_id
		WHERE d.handler_name=$1`, handler).Scan(&snapshot.Backlog, &snapshot.DeadLetters, &oldestSeconds); err != nil {
		return snapshot, fmt.Errorf("outbox: snapshot %s: %w", handler, err)
	}
	snapshot.OldestUndeliveredAge = time.Duration(oldestSeconds * float64(time.Second))
	return snapshot, nil
}
