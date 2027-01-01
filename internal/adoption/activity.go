package adoption

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/types"
)

var (
	ErrLoginConflict         = errors.New("adoption: login event ID conflicts with its receipt")
	ErrLoginRateLimited      = errors.New("adoption: login event rate limit exceeded")
	ErrLoginActorExcluded    = errors.New("adoption: machine identities cannot record logins")
	ErrLoginActorUnavailable = errors.New("adoption: login actor provenance is unavailable")
)

const coverageGapWriteTimeout = 250 * time.Millisecond

// ActivitySink is the narrow dependency exposed to catalog/scaffold handlers.
type ActivitySink interface {
	RecordMeaningfulRead(ctx context.Context, orgID, actorSubject string, actorClass types.ActorClass, operation string) error
}

type LoginEvent struct {
	OrgID           string
	ActorSubject    string
	ActorClass      types.ActorClass
	EventID         uuid.UUID
	ContractVersion string
}

type activityStore interface {
	RecordFact(ctx context.Context, fact Fact) (bool, error)
	RecordCoverageGap(ctx context.Context, key, orgID string, occurredAt time.Time, reason string) error
}

type ActivityRecorder struct {
	store      activityStore
	loginStore *Store
	now        func() time.Time
}

func NewActivityRecorder(store *Store) *ActivityRecorder {
	recorder := &ActivityRecorder{loginStore: store, now: time.Now}
	if store != nil {
		recorder.store = store
	}
	return recorder
}

func (r *ActivityRecorder) RecordMeaningfulRead(ctx context.Context, orgID, actorSubject string, actorClass types.ActorClass, operation string) error {
	if r == nil || r.store == nil {
		return fmt.Errorf("adoption: activity recorder is not configured")
	}
	if orgID == "" || !IsMeaningfulReadOperation(operation) {
		return fmt.Errorf("adoption: invalid meaningful read activity")
	}
	id := uuid.New()
	key := "server_activity:" + id.String()
	now := r.now().UTC()
	switch {
	case actorClass == types.ActorClassMachine:
		return nil
	case actorClass != types.ActorClassHuman || actorSubject == "":
		return r.recordCoverageGap(ctx, key, orgID, now, "actor_class_unknown")
	}
	_, err := r.store.RecordFact(ctx, Fact{
		Key: key, OrgID: orgID, ActorSubject: actorSubject, Kind: FactUserActivity,
		OccurredAt: now, Source: "server_activity", SourceReference: operation + ":" + id.String(),
		AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion,
	})
	if err == nil {
		return nil
	}
	gapErr := r.recordCoverageGap(ctx, key, orgID, now, "activity_recording_failed")
	if gapErr != nil {
		return errors.Join(err, gapErr)
	}
	return err
}

func (r *ActivityRecorder) recordCoverageGap(ctx context.Context, key, orgID string, occurredAt time.Time, reason string) error {
	gapCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), coverageGapWriteTimeout)
	defer cancel()
	if err := r.store.RecordCoverageGap(gapCtx, key, orgID, occurredAt, reason); err != nil {
		return fmt.Errorf("adoption: record %s coverage gap: %w", reason, err)
	}
	return nil
}

func (r *ActivityRecorder) RecordLogin(ctx context.Context, event LoginEvent) (bool, error) {
	if r == nil || r.store == nil || r.loginStore == nil || r.loginStore.database == nil {
		return false, fmt.Errorf("adoption: activity recorder is not configured")
	}
	if event.OrgID == "" || event.EventID == uuid.Nil || event.ContractVersion != "v1" {
		return false, fmt.Errorf("adoption: invalid login event")
	}
	now := r.now().UTC()
	switch {
	case event.ActorClass == types.ActorClassMachine:
		return false, ErrLoginActorExcluded
	case event.ActorClass != types.ActorClassHuman || event.ActorSubject == "":
		if err := r.recordCoverageGap(ctx, "login:"+event.EventID.String()+":actor-class", event.OrgID, now, "actor_class_unknown"); err != nil {
			return false, err
		}
		return false, ErrLoginActorUnavailable
	}
	requestHash := loginRequestHash(event)
	fact := Fact{
		Key: loginFactKey(event), OrgID: event.OrgID, ActorSubject: event.ActorSubject, Kind: FactLogin,
		OccurredAt: now, Source: "server_activity", SourceReference: event.EventID.String(),
		AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion,
	}
	replayed := false
	err := r.loginStore.database.WithTx(ctx, func(tx pgx.Tx) error {
		// All new events for one actor/org share a transaction-scoped lock so
		// concurrent requests cannot each observe the same sliding-window count.
		lockKey := event.OrgID + ":login:" + event.ActorSubject
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, lockKey); err != nil {
			return err
		}
		var existingHash string
		err := tx.QueryRow(ctx, `SELECT request_hash FROM adoption_event_receipts
			WHERE org_id=$1 AND actor_subject=$2 AND event_id=$3`, event.OrgID, event.ActorSubject, event.EventID).Scan(&existingHash)
		if err == nil {
			if existingHash != requestHash {
				return ErrLoginConflict
			}
			replayed = true
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("adoption: read login receipt: %w", err)
		}
		var recent int64
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM adoption_event_receipts
			WHERE org_id=$1 AND actor_subject=$2 AND received_at >= $3`, event.OrgID, event.ActorSubject, now.Add(-time.Minute)).Scan(&recent); err != nil {
			return err
		}
		if recent >= 30 {
			return ErrLoginRateLimited
		}
		inserted, err := recordFactTx(ctx, tx, fact)
		if err != nil {
			return err
		}
		if !inserted {
			return fmt.Errorf("adoption: login fact exists without its receipt")
		}
		if _, err := tx.Exec(ctx, `INSERT INTO adoption_event_receipts
			(org_id,actor_subject,event_id,contract_version,request_hash,fact_key,received_at)
			VALUES ($1,$2,$3,'v1',$4,$5,$6)`, event.OrgID, event.ActorSubject, event.EventID,
			requestHash, fact.Key, now); err != nil {
			return fmt.Errorf("adoption: insert login receipt: %w", err)
		}
		return nil
	})
	return replayed, err
}

func loginFactKey(event LoginEvent) string {
	digest := sha256.Sum256([]byte("login\x00" + event.OrgID + "\x00" + event.ActorSubject + "\x00" + event.EventID.String()))
	return "login:" + hex.EncodeToString(digest[:])
}

func loginRequestHash(event LoginEvent) string {
	digest := sha256.Sum256([]byte(event.ContractVersion + "\x00" + event.OrgID + "\x00" + event.ActorSubject + "\x00" + event.EventID.String()))
	return hex.EncodeToString(digest[:])
}
