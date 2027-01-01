package adoption

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/db"
)

// Store owns canonical activity persistence and aggregate SQL.
type Store struct {
	database *db.DB
}

func NewStore(database *db.DB) *Store { return &Store{database: database} }

// RecordFact inserts a canonical fact and its event-time bucket idempotently.
func (s *Store) RecordFact(ctx context.Context, fact Fact) (bool, error) {
	if s == nil || s.database == nil {
		return false, fmt.Errorf("adoption: database is required")
	}
	fact, err := normalizeFact(fact)
	if err != nil {
		return false, err
	}
	inserted := false
	err = s.database.WithTx(ctx, func(tx pgx.Tx) error {
		var err error
		inserted, err = recordFactTx(ctx, tx, fact)
		return err
	})
	return inserted, err
}

func normalizeFact(fact Fact) (Fact, error) {
	if fact.Key == "" || fact.OrgID == "" || fact.OccurredAt.IsZero() || fact.Source == "" || fact.SourceReference == "" || fact.AttributionSource == "" {
		return Fact{}, fmt.Errorf("adoption: fact identity, ownership, event time, source, and attribution are required")
	}
	if fact.Kind != FactUserActivity && fact.Kind != FactLogin && fact.Kind != FactManagedOperation {
		return Fact{}, fmt.Errorf("adoption: invalid fact kind %q", fact.Kind)
	}
	if fact.Kind != FactManagedOperation && fact.ActorSubject == "" {
		return Fact{}, fmt.Errorf("adoption: user and login facts require an authenticated actor")
	}
	if fact.RuleVersion == "" {
		fact.RuleVersion = RuleVersion
	}
	fact.OccurredAt = fact.OccurredAt.UTC()
	return fact, nil
}

func recordFactTx(ctx context.Context, tx pgx.Tx, fact Fact) (bool, error) {
	bucketStart := BucketStart(fact.OccurredAt)
	var key string
	err := tx.QueryRow(ctx, `INSERT INTO adoption_activity_facts
		(fact_key,org_id,actor_subject,kind,feature,cluster_id,occurred_at,source,source_reference,attribution_source,rule_version)
		VALUES ($1,$2,NULLIF($3,''),$4,NULLIF($5,''),NULLIF($6,''),$7,$8,$9,$10,$11)
		ON CONFLICT (fact_key) DO NOTHING RETURNING fact_key`,
		fact.Key, fact.OrgID, fact.ActorSubject, fact.Kind, fact.Feature, fact.ClusterID, fact.OccurredAt,
		fact.Source, fact.SourceReference, fact.AttributionSource, fact.RuleVersion).Scan(&key)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("adoption: insert fact: %w", err)
	}
	var generation uint64
	if err := tx.QueryRow(ctx, `UPDATE adoption_refresh_state SET
		fact_generation=fact_generation+1,updated_at=now() WHERE id=1 RETURNING fact_generation`).Scan(&generation); err != nil {
		return false, fmt.Errorf("adoption: advance fact generation: %w", err)
	}
	bucketKey := activityBucketKey(bucketStart, fact)
	if _, err := tx.Exec(ctx, `INSERT INTO adoption_activity_buckets
		(bucket_key,bucket_start,org_id,kind,actor_subject,feature,cluster_id,fact_count,last_generation)
		VALUES ($1,$2,$3,$4,$5,$6,$7,1,$8)
		ON CONFLICT (bucket_start,org_id,kind,actor_subject,feature,cluster_id) DO UPDATE
		SET fact_count = adoption_activity_buckets.fact_count + 1,last_generation=EXCLUDED.last_generation`, bucketKey, bucketStart, fact.OrgID, fact.Kind,
		fact.ActorSubject, fact.Feature, fact.ClusterID, generation); err != nil {
		return false, fmt.Errorf("adoption: upsert activity bucket: %w", err)
	}
	// A bucket at the watermark is the next open bucket, not a late fact. Only
	// strictly older buckets create scoped repair work and an unknown state.
	if _, err := tx.Exec(ctx, `WITH scopes(scope,org_id) AS (
			VALUES ('organization',$3),('instance','')
		), windows(window_key) AS (VALUES ('24h'),('7d'),('30d'))
		INSERT INTO adoption_repair_windows
			(scope,org_id,window_key,bucket_start,fact_generation,rule_version)
		SELECT scopes.scope,scopes.org_id,windows.window_key,$1,$2,$4
		FROM adoption_refresh_state CROSS JOIN scopes CROSS JOIN windows
		WHERE id=1 AND source_watermark IS NOT NULL AND $1 < source_watermark
		ON CONFLICT (scope,org_id,window_key,bucket_start,rule_version) DO NOTHING`,
		bucketStart, generation, fact.OrgID, RuleVersion); err != nil {
		return false, fmt.Errorf("adoption: record scoped late-fact repair: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE adoption_refresh_state SET repair_pending=TRUE,updated_at=now()
		WHERE id=1 AND source_watermark IS NOT NULL AND $1 < source_watermark`, bucketStart); err != nil {
		return false, fmt.Errorf("adoption: mark late-fact repair: %w", err)
	}
	return true, nil
}

func activityBucketKey(bucketStart time.Time, fact Fact) string {
	value := bucketStart.Format(time.RFC3339Nano) + "\x00" + fact.OrgID + "\x00" + fact.Kind + "\x00" +
		fact.ActorSubject + "\x00" + fact.Feature + "\x00" + fact.ClusterID
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

func (s *Store) Snapshot(ctx context.Context, scope, orgID string, window Window, asOf time.Time) (RollingAggregate, error) {
	aggregate := RollingAggregate{Scope: scope, OrgID: orgID, Window: window, AsOf: asOf.UTC(), RuleVersion: RuleVersion}
	err := s.database.Pool.QueryRow(ctx, `SELECT active_users,logins,active_organizations,actively_managed_clusters,complete,coverage_start
		FROM adoption_rolling_aggregates
		WHERE scope=$1 AND org_id=$2 AND window_key=$3 AND as_of=$4 AND rule_version=$5`,
		scope, orgID, string(window), asOf.UTC(), RuleVersion).
		Scan(&aggregate.ActiveUsers, &aggregate.Logins, &aggregate.ActiveOrganizations, &aggregate.ActivelyManagedClusters,
			&aggregate.Complete, &aggregate.CoverageStart)
	if err != nil {
		return RollingAggregate{}, fmt.Errorf("adoption: read rolling snapshot: %w", err)
	}
	return aggregate, nil
}
