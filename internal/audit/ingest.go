package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/types"
)

const maxExternalPayloadBytes = 32 * 1024

var (
	externalEventIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	externalActionPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	externalObjectPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)

	ErrInvalidExternalEvent  = errors.New("audit: invalid external event")
	ErrExternalEventConflict = errors.New("audit: external event ID already has different content")
)

// ExternalEvent is the generic machine-service audit shape. Its payload is
// intentionally opaque: commercial semantics belong to the authenticated caller.
type ExternalEvent struct {
	ClientID     string
	EventID      string
	OrgID        string
	Actor        string
	Impersonator string
	Action       string
	ObjectType   string
	ObjectID     string
	Payload      json.RawMessage
}

// ValidateExternalEvent bounds generic external input without interpreting it.
func ValidateExternalEvent(event ExternalEvent) error {
	invalid := func(message string) error {
		return fmt.Errorf("%w: %s", ErrInvalidExternalEvent, message)
	}
	if event.ClientID == "" || !externalEventIDPattern.MatchString(event.EventID) {
		return invalid("client and event identity are required")
	}
	if !externalActionPattern.MatchString(event.Action) || !externalObjectPattern.MatchString(event.ObjectType) {
		return invalid("invalid action or object type")
	}
	if event.OrgID == "" || strings.TrimSpace(event.Actor) == "" || len(event.Actor) > 256 ||
		strings.TrimSpace(event.ObjectID) == "" || len(event.ObjectID) > 256 {
		return invalid("tenant, actor, and object ID are required")
	}
	if strings.ContainsAny(event.Actor+event.ObjectID, "\x00\r\n\t") {
		return invalid("actor and object ID contain control characters")
	}
	trimmedPayload := bytes.TrimSpace(event.Payload)
	if len(event.Payload) > 0 && len(trimmedPayload) == 0 {
		return invalid("payload must be a JSON object no larger than 32 KiB")
	}
	if len(event.Payload) > maxExternalPayloadBytes || len(trimmedPayload) > 0 &&
		(trimmedPayload[0] != '{' || !json.Valid(trimmedPayload)) {
		return invalid("payload must be a JSON object no larger than 32 KiB")
	}
	return nil
}

// RecordExternal atomically appends an audit row and its generic idempotency
// ledger entry. A matching replay returns the original row; substitution fails.
func (s *Store) RecordExternal(ctx context.Context, database *db.DB, event ExternalEvent) (types.AuditEvent, bool, error) {
	if database == nil {
		return types.AuditEvent{}, false, fmt.Errorf("audit: database is required")
	}
	if len(event.Payload) == 0 {
		event.Payload = json.RawMessage(`{}`)
	}
	if err := ValidateExternalEvent(event); err != nil {
		return types.AuditEvent{}, false, err
	}
	canonical, err := json.Marshal(struct {
		OrgID      string          `json:"orgId"`
		Actor      string          `json:"actor"`
		Action     string          `json:"action"`
		ObjectType string          `json:"objectType"`
		ObjectID   string          `json:"objectId"`
		Payload    json.RawMessage `json:"payload"`
	}{event.OrgID, event.Actor, event.Action, event.ObjectType, event.ObjectID, event.Payload})
	if err != nil {
		return types.AuditEvent{}, false, fmt.Errorf("audit: canonicalize external event: %w", err)
	}
	digest := sha256.Sum256(canonical)
	requestHash := hex.EncodeToString(digest[:])

	var stored types.AuditEvent
	replay := false
	err = database.WithTx(ctx, func(tx pgx.Tx) error {
		lockKey := "audit-ingestion:" + event.ClientID + ":" + event.EventID
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, lockKey); err != nil {
			return err
		}
		var eventID, existingHash string
		err := tx.QueryRow(ctx, `SELECT audit_event_id, request_hash FROM audit_ingestions
			WHERE client_id=$1 AND event_id=$2`, event.ClientID, event.EventID).Scan(&eventID, &existingHash)
		if err == nil {
			if existingHash != requestHash {
				return ErrExternalEventConflict
			}
			stored, err = readAuditEvent(ctx, tx, eventID)
			if err == nil {
				replay = true
			}
			return err
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}

		stored = types.AuditEvent{
			OrgID: event.OrgID, Actor: event.Actor, ActorClass: types.ActorClassMachine, Impersonator: event.Impersonator,
			Action: event.Action, ObjectType: event.ObjectType, ObjectID: event.ObjectID,
			Payload: event.Payload,
		}
		if err := s.Record(ctx, tx, &stored); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO audit_ingestions
			(client_id, event_id, org_id, request_hash, audit_event_id)
			VALUES ($1,$2,$3,$4,$5)`,
			event.ClientID, event.EventID, event.OrgID, requestHash, stored.ID)
		return err
	})
	if err != nil {
		return types.AuditEvent{}, false, err
	}
	return stored, replay, nil
}

func readAuditEvent(ctx context.Context, q db.Querier, id string) (types.AuditEvent, error) {
	var event types.AuditEvent
	err := q.QueryRow(ctx, `SELECT id, org_id, actor, actor_class, COALESCE(impersonator,''), action,
		object_type, object_id, payload, created_at FROM audit_events WHERE id=$1`, id).
		Scan(&event.ID, &event.OrgID, &event.Actor, &event.ActorClass, &event.Impersonator, &event.Action,
			&event.ObjectType, &event.ObjectID, &event.Payload, &event.CreatedAt)
	return event, err
}
