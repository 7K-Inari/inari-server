package adoption

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/types"
)

type BackfillRequest struct {
	From                 time.Time
	To                   time.Time
	Batch                int
	MaxBatches           int
	OrgID                string
	Verify               bool
	UseIncrementalCursor bool
	Reconcile            bool
}

type BackfillResult struct {
	Batches    int
	Facts      int
	Mismatches int
	Complete   bool
}

func (s *Store) Backfill(ctx context.Context, request BackfillRequest) (BackfillResult, error) {
	request, err := normalizeBackfillRequest(request)
	if err != nil {
		return BackfillResult{}, err
	}
	result := BackfillResult{}
	complete := true
	for _, source := range []string{"audit_hot", "audit_archive"} {
		done, err := s.backfillAuditSource(ctx, request, source, &result)
		if err != nil {
			return result, err
		}
		complete = complete && done
		if result.Batches >= request.MaxBatches {
			return result, nil
		}
	}
	done, err := s.backfillOutbox(ctx, request, &result)
	if err != nil {
		return result, err
	}
	result.Complete = complete && done
	if result.Complete && request.OrgID == "" && !request.Verify {
		err := s.database.WithTx(ctx, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `UPDATE adoption_refresh_state SET
				coverage_start = CASE WHEN coverage_start IS NULL OR coverage_start > $1 THEN $1 ELSE coverage_start END,
				updated_at = now() WHERE id=1`, request.From); err != nil {
				return fmt.Errorf("adoption: publish backfill coverage: %w", err)
			}
			if request.UseIncrementalCursor && request.Reconcile {
				// A completed reconciliation cycle starts again at From on the next
				// pass. Live cursors are deliberately left at their high-water marks.
				if _, err := tx.Exec(ctx, `DELETE FROM adoption_ingest_cursors
					WHERE source_name IN ('audit_hot_reconcile','audit_archive_reconcile','outbox_reconcile')`); err != nil {
					return fmt.Errorf("adoption: restart reconciliation cycle: %w", err)
				}
			}
			return nil
		})
		if err != nil {
			return result, err
		}
	}
	return result, nil
}

func normalizeBackfillRequest(request BackfillRequest) (BackfillRequest, error) {
	request.From = request.From.UTC()
	request.To = request.To.UTC()
	if request.From.IsZero() || request.To.IsZero() || !request.From.Before(request.To) {
		return request, fmt.Errorf("adoption: backfill requires from < to")
	}
	if request.From.Before(request.To.AddDate(0, -13, 0)) {
		return request, fmt.Errorf("adoption: backfill range exceeds 13 calendar months")
	}
	if request.Reconcile && (!request.UseIncrementalCursor || request.OrgID != "" || request.Verify) {
		return request, fmt.Errorf("adoption: reconciliation requires unfiltered incremental ingestion")
	}
	if request.Batch == 0 {
		request.Batch = 100
	}
	if request.Batch < 1 || request.Batch > 500 {
		return request, fmt.Errorf("adoption: backfill batch must be between 1 and 500")
	}
	if request.MaxBatches == 0 {
		request.MaxBatches = 4
	}
	if request.MaxBatches < 1 {
		return request, fmt.Errorf("adoption: backfill max-batches must be positive")
	}
	return request, nil
}

type auditSourceRow struct {
	event types.AuditEvent
	id    uuid.UUID
}

func (s *Store) backfillAuditSource(ctx context.Context, request BackfillRequest, source string, result *BackfillResult) (bool, error) {
	table := "audit_events"
	if source == "audit_archive" {
		table = "audit_archive"
	}
	started, cursorTime, cursorID, err := s.auditCursor(ctx, request, source)
	if err != nil {
		return false, err
	}
	for result.Batches < request.MaxBatches {
		query := `SELECT id,org_id,actor,COALESCE(impersonator,''),action,object_type,object_id,created_at FROM ` + table + `
			WHERE created_at >= $1 AND created_at < $2 AND ($3 = '' OR org_id = $3)
			  AND ((NOT $4) OR created_at > $5 OR (created_at = $5 AND id > $6))
			ORDER BY created_at,id LIMIT $7`
		rows, err := s.database.Pool.Query(ctx, query, request.From, request.To, request.OrgID, started, cursorTime, cursorID, request.Batch)
		if err != nil {
			return false, fmt.Errorf("adoption: select %s backfill: %w", source, err)
		}
		var batch []auditSourceRow
		for rows.Next() {
			var row auditSourceRow
			if err := rows.Scan(&row.id, &row.event.OrgID, &row.event.Actor, &row.event.Impersonator, &row.event.Action,
				&row.event.ObjectType, &row.event.ObjectID, &row.event.CreatedAt); err != nil {
				rows.Close()
				return false, err
			}
			row.event.ID = row.id.String()
			batch = append(batch, row)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return false, err
		}
		if len(batch) == 0 {
			return true, nil
		}
		inserted, mismatches := 0, 0
		err = s.database.WithTx(ctx, func(tx pgx.Tx) error {
			for _, row := range batch {
				classification := ClassifyAuditEvent(row.event)
				if classification.UserActivity {
					fact := Fact{Key: "audit:" + row.event.ID + ":user", OrgID: row.event.OrgID, ActorSubject: row.event.Actor,
						Kind: FactUserActivity, Feature: classification.Feature, OccurredAt: row.event.CreatedAt, Source: source,
						SourceReference: row.event.ID, AttributionSource: "audit_event_time_ownership", RuleVersion: RuleVersion}
					ok, missing, err := processBackfillFact(ctx, tx, fact, request.Verify)
					if err != nil {
						return err
					}
					if missing {
						mismatches++
					}
					if ok {
						inserted++
					}
				}
				if classification.ManagedOperation {
					fact := Fact{Key: "audit:" + row.event.ID + ":managed", OrgID: row.event.OrgID, Kind: FactManagedOperation,
						Feature: classification.Feature, ClusterID: classification.ClusterID, OccurredAt: row.event.CreatedAt, Source: source,
						SourceReference: row.event.ID, AttributionSource: "audit_event_time_ownership", RuleVersion: RuleVersion}
					ok, missing, err := processBackfillFact(ctx, tx, fact, request.Verify)
					if err != nil {
						return err
					}
					if missing {
						mismatches++
					}
					if ok {
						inserted++
					}
				}
			}
			last := batch[len(batch)-1]
			if request.OrgID == "" && !request.Verify && request.UseIncrementalCursor {
				if _, err := tx.Exec(ctx, `INSERT INTO adoption_ingest_cursors
					(source_name,cursor_time,cursor_id,rule_version,updated_at) VALUES ($1,$2,$3,$4,now())
					ON CONFLICT (source_name) DO UPDATE SET cursor_time=EXCLUDED.cursor_time,cursor_id=EXCLUDED.cursor_id,
					rule_version=EXCLUDED.rule_version,updated_at=now()`, backfillCursorName(request, source), last.event.CreatedAt, last.event.ID, RuleVersion); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return false, fmt.Errorf("adoption: persist %s batch: %w", source, err)
		}
		result.Batches++
		result.Facts += inserted
		result.Mismatches += mismatches
		last := batch[len(batch)-1]
		started, cursorTime, cursorID = true, last.event.CreatedAt, last.id
		if len(batch) < request.Batch {
			return true, nil
		}
	}
	return false, nil
}

func recordNormalizedFactTx(ctx context.Context, tx pgx.Tx, fact Fact) (bool, error) {
	normalized, err := normalizeFact(fact)
	if err != nil {
		return false, err
	}
	return recordFactTx(ctx, tx, normalized)
}

func processBackfillFact(ctx context.Context, tx pgx.Tx, fact Fact, verify bool) (bool, bool, error) {
	if !verify {
		inserted, err := recordNormalizedFactTx(ctx, tx, fact)
		return inserted, false, err
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM adoption_activity_facts WHERE fact_key=$1)`, fact.Key).Scan(&exists); err != nil {
		return false, false, err
	}
	return false, !exists, nil
}

func backfillCursorName(request BackfillRequest, source string) string {
	if request.Reconcile {
		return source + "_reconcile"
	}
	return source
}

func (s *Store) auditCursor(ctx context.Context, request BackfillRequest, source string) (bool, time.Time, uuid.UUID, error) {
	if request.OrgID != "" || request.Verify || !request.UseIncrementalCursor {
		return false, request.From, uuid.Nil, nil
	}
	var cursorTime *time.Time
	var cursorText string
	err := s.database.Pool.QueryRow(ctx, `SELECT cursor_time,cursor_id FROM adoption_ingest_cursors WHERE source_name=$1`, backfillCursorName(request, source)).Scan(&cursorTime, &cursorText)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, request.From, uuid.Nil, nil
	}
	if err != nil {
		return false, time.Time{}, uuid.Nil, err
	}
	if cursorTime == nil || cursorTime.Before(request.From) || !cursorTime.Before(request.To) {
		return false, request.From, uuid.Nil, nil
	}
	cursorID, err := uuid.Parse(cursorText)
	if err != nil {
		return false, request.From, uuid.Nil, nil
	}
	return true, cursorTime.UTC(), cursorID, nil
}

type outboxSourceRow struct {
	id         int64
	orgID      string
	eventType  string
	payload    json.RawMessage
	occurredAt time.Time
}

func (s *Store) backfillOutbox(ctx context.Context, request BackfillRequest, result *BackfillResult) (bool, error) {
	started, cursorTime, cursorID, err := s.outboxCursor(ctx, request)
	if err != nil {
		return false, err
	}
	for result.Batches < request.MaxBatches {
		rows, err := s.database.Pool.Query(ctx, `SELECT id,org_id,event_type,payload,occurred_at FROM outbox
			WHERE occurred_at >= $1 AND occurred_at < $2 AND ($3 = '' OR org_id = $3)
			  AND ((NOT $4) OR occurred_at > $5 OR (occurred_at = $5 AND id > $6))
			ORDER BY occurred_at,id LIMIT $7`, request.From, request.To, request.OrgID, started, cursorTime, cursorID, request.Batch)
		if err != nil {
			return false, fmt.Errorf("adoption: select outbox backfill: %w", err)
		}
		var batch []outboxSourceRow
		for rows.Next() {
			var row outboxSourceRow
			if err := rows.Scan(&row.id, &row.orgID, &row.eventType, &row.payload, &row.occurredAt); err != nil {
				rows.Close()
				return false, err
			}
			batch = append(batch, row)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return false, err
		}
		if len(batch) == 0 {
			return true, nil
		}
		inserted, mismatches := 0, 0
		err = s.database.WithTx(ctx, func(tx pgx.Tx) error {
			for _, row := range batch {
				fact, ok, err := outboxManagedFact(row, request)
				if err != nil {
					return err
				}
				if !ok {
					continue
				}
				insertedFact, missing, err := processBackfillFact(ctx, tx, fact, request.Verify)
				if err != nil {
					return err
				}
				if missing {
					mismatches++
				}
				if insertedFact {
					inserted++
				}
			}
			last := batch[len(batch)-1]
			if request.OrgID == "" && !request.Verify && request.UseIncrementalCursor {
				if _, err := tx.Exec(ctx, `INSERT INTO adoption_ingest_cursors
					(source_name,cursor_time,cursor_id,rule_version,updated_at) VALUES ($1,$2,$3,$4,now())
					ON CONFLICT (source_name) DO UPDATE SET cursor_time=EXCLUDED.cursor_time,cursor_id=EXCLUDED.cursor_id,
					rule_version=EXCLUDED.rule_version,updated_at=now()`, backfillCursorName(request, "outbox"), last.occurredAt, strconv.FormatInt(last.id, 10), RuleVersion); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return false, fmt.Errorf("adoption: persist outbox batch: %w", err)
		}
		result.Batches++
		result.Facts += inserted
		result.Mismatches += mismatches
		last := batch[len(batch)-1]
		started, cursorTime, cursorID = true, last.occurredAt, last.id
		if len(batch) < request.Batch {
			return true, nil
		}
	}
	return false, nil
}

func (s *Store) outboxCursor(ctx context.Context, request BackfillRequest) (bool, time.Time, int64, error) {
	if request.OrgID != "" || request.Verify || !request.UseIncrementalCursor {
		return false, request.From, 0, nil
	}
	var cursorTime *time.Time
	var cursorText string
	err := s.database.Pool.QueryRow(ctx, `SELECT cursor_time,cursor_id FROM adoption_ingest_cursors WHERE source_name=$1`, backfillCursorName(request, "outbox")).Scan(&cursorTime, &cursorText)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, request.From, 0, nil
	}
	if err != nil {
		return false, time.Time{}, 0, err
	}
	if cursorTime == nil || cursorTime.Before(request.From) || !cursorTime.Before(request.To) {
		return false, request.From, 0, nil
	}
	cursorID, err := strconv.ParseInt(cursorText, 10, 64)
	if err != nil {
		return false, request.From, 0, nil
	}
	return true, cursorTime.UTC(), cursorID, nil
}

func outboxManagedFact(row outboxSourceRow, request BackfillRequest) (Fact, bool, error) {
	base := Fact{Key: "outbox:" + strconv.FormatInt(row.id, 10) + ":managed", OrgID: row.orgID, Kind: FactManagedOperation,
		OccurredAt: row.occurredAt, Source: "outbox", SourceReference: strconv.FormatInt(row.id, 10),
		AttributionSource: "outbox_workflow_ownership", RuleVersion: RuleVersion}
	inRange := func(value time.Time) bool {
		value = value.UTC()
		return !value.Before(request.From) && value.Before(request.To)
	}
	switch row.eventType {
	case types.EventInstanceStatus:
		var payload types.InstancePayload
		if err := json.Unmarshal(row.payload, &payload); err != nil {
			return Fact{}, false, fmt.Errorf("adoption: decode instance status outbox %d: %w", row.id, err)
		}
		if payload.OrgID == "" || payload.OrgID != row.orgID || payload.OperationFinishedAt == nil || payload.SyncOperationID == "" ||
			payload.SyncOperationPhase != "Succeeded" || payload.Health != "healthy" || payload.ClusterID == "" || !inRange(*payload.OperationFinishedAt) {
			return Fact{}, false, nil
		}
		base.OccurredAt = payload.OperationFinishedAt.UTC()
		base.Feature = FeatureDeployments
		base.ClusterID = payload.ClusterID
		return base, true, nil
	case types.EventClusterRegistered:
		var payload types.ClusterPayload
		if err := json.Unmarshal(row.payload, &payload); err != nil {
			return Fact{}, false, fmt.Errorf("adoption: decode cluster registration outbox %d: %w", row.id, err)
		}
		if payload.OrgID == "" || payload.OrgID != row.orgID || payload.ClusterID == "" || !inRange(row.occurredAt) {
			return Fact{}, false, nil
		}
		base.ClusterID = payload.ClusterID
		return base, true, nil
	case types.EventRolloutCompleted:
		var payload types.RolloutPayload
		if err := json.Unmarshal(row.payload, &payload); err != nil {
			return Fact{}, false, fmt.Errorf("adoption: decode rollout outbox %d: %w", row.id, err)
		}
		if payload.OrgID == "" || payload.OrgID != row.orgID || !inRange(row.occurredAt) {
			return Fact{}, false, nil
		}
		base.Feature = FeatureFleetRollouts
		return base, true, nil
	case "platform-resource.provisioned":
		var payload types.PlatformResourcePayload
		if err := json.Unmarshal(row.payload, &payload); err != nil {
			return Fact{}, false, fmt.Errorf("adoption: decode platform resource outbox %d: %w", row.id, err)
		}
		if payload.OrgID == "" || payload.OrgID != row.orgID || string(payload.Status) != "ready" || !inRange(row.occurredAt) {
			return Fact{}, false, nil
		}
		return base, true, nil
	default:
		return Fact{}, false, nil
	}
}
