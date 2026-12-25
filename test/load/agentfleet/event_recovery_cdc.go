package agentfleet

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/db"
)

var eventRecoverySlotRE = regexp.MustCompile(`^w6_[a-z0-9_]+$`)

// RawChange is one committed logical-decoding record retained as protected raw
// evidence. Sequence is assigned by the run-owned capture, never by wall time.
type RawChange struct {
	Sequence uint64
	LSN      string
	XID      string
	Data     string
}

// ChangeCapture owns one isolated logical-decoding slot and its accumulated
// immutable transition history.
type ChangeCapture struct {
	database    *db.DB
	Slot        string
	StartLSN    string
	Raw         []RawChange
	Transitions []ClaimTransition
	position    uint64
	current     map[int64]ClaimTransition
}

// StartEventRecoveryCapture validates and creates a fresh isolated slot. The
// caller must own the dedicated database and eventually call Close.
func StartEventRecoveryCapture(ctx context.Context, database *db.DB, slot string) (*ChangeCapture, error) {
	if database == nil || database.Pool == nil {
		return nil, errors.New("event recovery: capture database is required")
	}
	if len(slot) > 63 || !eventRecoverySlotRE.MatchString(slot) {
		return nil, errors.New("event recovery: slot must be a short lowercase run-owned w6_ identifier")
	}
	var walLevel string
	if err := database.Pool.QueryRow(ctx, "SHOW wal_level").Scan(&walLevel); err != nil {
		return nil, fmt.Errorf("event recovery: read wal_level: %w", err)
	}
	if walLevel != "logical" {
		return nil, fmt.Errorf("event recovery: isolated DB wal_level=%q, want logical", walLevel)
	}
	var startLSN string
	if err := database.Pool.QueryRow(ctx, "SELECT slot_name, lsn FROM pg_create_logical_replication_slot($1,'test_decoding')", slot).Scan(&slot, &startLSN); err != nil {
		return nil, fmt.Errorf("event recovery: create run-owned logical slot: %w", err)
	}
	return &ChangeCapture{database: database, Slot: slot, StartLSN: startLSN, current: map[int64]ClaimTransition{}}, nil
}

// ReadCommitted consumes newly committed changes and preserves claim history.
// pg_logical_slot_get_changes emits committed records only; capture order is
// retained independently of the mutable current row.
func (c *ChangeCapture) ReadCommitted(ctx context.Context) error {
	if c == nil || c.database == nil || c.database.Pool == nil || c.current == nil {
		return errors.New("event recovery: capture is not initialized")
	}
	rows, err := c.database.Pool.Query(ctx, "SELECT lsn::text,xid::text,data FROM pg_logical_slot_get_changes($1,NULL,NULL)", c.Slot)
	if err != nil {
		return fmt.Errorf("event recovery: read committed changes: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var change RawChange
		if err := rows.Scan(&change.LSN, &change.XID, &change.Data); err != nil {
			return err
		}
		c.position++
		change.Sequence = c.position
		c.Raw = append(c.Raw, change)
		eventID := deliveryEventID(change.Data)
		var previous *ClaimTransition
		if current, found := c.current[eventID]; found {
			previous = &current
		}
		transition, relevant, err := decodeDeliveryChange(change, previous)
		if err != nil {
			return err
		}
		if relevant {
			c.current[transition.EventID] = transition
			c.Transitions = append(c.Transitions, transition)
		}
	}
	return rows.Err()
}

// Close drops only this run's inactive replication slot. It is idempotent after
// partial setup and refuses to drop an active slot owned by another consumer.
func (c *ChangeCapture) Close(ctx context.Context) error {
	if c == nil || c.database == nil || c.database.Pool == nil {
		return nil
	}
	var active bool
	err := c.database.Pool.QueryRow(ctx, "SELECT active FROM pg_replication_slots WHERE slot_name=$1", c.Slot).Scan(&active)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if active {
		return errors.New("event recovery: refusing to drop an active replication slot")
	}
	_, err = c.database.Pool.Exec(ctx, "SELECT pg_drop_replication_slot($1)", c.Slot)
	return err
}

func deliveryEventID(data string) int64 {
	const prefix = "table public.outbox_deliveries: UPDATE:"
	if !strings.HasPrefix(data, prefix) {
		return 0
	}
	fields, err := splitTestDecodingFields(strings.TrimPrefix(data, prefix))
	if err != nil {
		return 0
	}
	id, _ := strconv.ParseInt(fields["outbox_event_id"], 10, 64)
	return id
}

func decodeDeliveryChange(change RawChange, previous *ClaimTransition) (ClaimTransition, bool, error) {
	const prefix = "table public.outbox_deliveries: UPDATE:"
	if !strings.HasPrefix(change.Data, prefix) {
		return ClaimTransition{}, false, nil
	}
	fields, err := splitTestDecodingFields(strings.TrimPrefix(change.Data, prefix))
	if err != nil {
		return ClaimTransition{}, true, err
	}
	transition := ClaimTransition{Sequence: change.Sequence, LSN: change.LSN, XID: change.XID}
	for key, value := range fields {
		switch key {
		case "outbox_event_id":
			transition.EventID, err = strconv.ParseInt(value, 10, 64)
		case "status":
			transition.Status = value
		case "attempts":
			transition.Attempts, err = strconv.Atoi(value)
		case "claim_token":
			transition.ClaimToken = value
		case "leased_by":
			transition.LeasedBy = value
		case "leased_at":
			transition.LeasedAt, err = parseChangeTime(value)
		case "lease_expires_at":
			transition.LeaseExpiresAt, err = parseChangeTime(value)
		case "completed_at":
			transition.CompletedAt, err = parseChangeTime(value)
		case "updated_at":
			transition.UpdatedAt, err = parseChangeTime(value)
		}
		if err != nil {
			return ClaimTransition{}, true, fmt.Errorf("event recovery: decode %s: %w", key, err)
		}
	}
	if transition.EventID <= 0 || transition.Status == "" || transition.Attempts <= 0 {
		return ClaimTransition{}, true, errors.New("event recovery: delivery update lacks event/status/attempts")
	}
	switch transition.Status {
	case "delivered", "retry", "dead_letter":
		if previous == nil {
			return ClaimTransition{}, true, errors.New("event recovery: outcome lacks preceding claim")
		}
		transition.Kind = "complete"
		return transition, true, nil
	case "claimed":
		if transition.ClaimToken == "" || transition.LeasedBy == "" || transition.LeasedAt.IsZero() || transition.LeaseExpiresAt.IsZero() {
			return ClaimTransition{}, true, errors.New("event recovery: claimed transition lacks token/owner/timestamps")
		}
		if previous == nil || previous.ClaimToken == "" || previous.ClaimToken != transition.ClaimToken {
			transition.Kind = "claim"
			return transition, true, nil
		}
		if previous.LeasedBy != transition.LeasedBy || previous.LeasedAt != transition.LeasedAt || !transition.LeaseExpiresAt.After(previous.LeaseExpiresAt) {
			return ClaimTransition{}, true, errors.New("event recovery: ambiguous claimed transition")
		}
		transition.Kind = "renew"
		return transition, true, nil
	default:
		return ClaimTransition{}, true, fmt.Errorf("event recovery: unsupported delivery status %q", transition.Status)
	}
}

func splitTestDecodingFields(input string) (map[string]string, error) {
	var tokens []string
	start := -1
	quoted := false
	bracketDepth := 0
	for i := 0; i < len(input); i++ {
		if input[i] == '\'' {
			if quoted && i+1 < len(input) && input[i+1] == '\'' {
				i++
				continue
			}
			quoted = !quoted
		}
		if !quoted {
			switch input[i] {
			case '[':
				bracketDepth++
			case ']':
				bracketDepth--
				if bracketDepth < 0 {
					return nil, errors.New("event recovery: unbalanced type annotation")
				}
			}
		}
		if unicode.IsSpace(rune(input[i])) && !quoted && bracketDepth == 0 {
			if start >= 0 {
				tokens = append(tokens, input[start:i])
				start = -1
			}
			continue
		}
		if start < 0 {
			start = i
		}
	}
	if quoted || bracketDepth != 0 {
		return nil, errors.New("event recovery: unterminated quoted value or type annotation")
	}
	if start >= 0 {
		tokens = append(tokens, input[start:])
	}
	fields := make(map[string]string, len(tokens))
	for _, token := range tokens {
		key, value, found := strings.Cut(token, ":")
		if !found || key == "" {
			return nil, fmt.Errorf("event recovery: malformed field %q", token)
		}
		// test_decoding appends SQL types such as [timestamp with time zone]
		// to column names; the canonical field name precedes the annotation.
		key = strings.SplitN(key, "[", 2)[0]
		if _, exists := fields[key]; exists {
			return nil, fmt.Errorf("event recovery: duplicate field %q", key)
		}
		if value == "NULL" || value == "null" {
			value = ""
		} else if len(value) >= 2 && value[0] == '\'' && value[len(value)-1] == '\'' {
			value = strings.ReplaceAll(value[1:len(value)-1], "''", "'")
		} else if strings.Contains(value, " ") {
			return nil, fmt.Errorf("event recovery: unquoted whitespace in %q", key)
		}
		fields[key] = value
	}
	return fields, nil
}

func parseChangeTime(value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, nil
	}
	for _, layout := range []string{
		"2006-01-02 15:04:05.999999999Z07:00",
		"2006-01-02 15:04:05.999999999Z07",
		time.RFC3339Nano,
	} {
		parsed, err := time.Parse(layout, value)
		if err == nil {
			return parsed, nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid PostgreSQL timestamp %q", value)
}
