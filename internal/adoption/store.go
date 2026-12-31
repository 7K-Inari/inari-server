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
	if _, err := tx.Exec(ctx, `UPDATE adoption_refresh_state SET
		fact_generation=fact_generation+1,updated_at=now() WHERE id=1`); err != nil {
		return false, fmt.Errorf("adoption: advance fact generation: %w", err)
	}
	bucketKey := activityBucketKey(bucketStart, fact)
	if _, err := tx.Exec(ctx, `INSERT INTO adoption_activity_buckets
		(bucket_key,bucket_start,org_id,kind,actor_subject,feature,cluster_id,fact_count)
		VALUES ($1,$2,$3,$4,$5,$6,$7,1)
		ON CONFLICT (bucket_start,org_id,kind,actor_subject,feature,cluster_id) DO UPDATE
		SET fact_count = adoption_activity_buckets.fact_count + 1`, bucketKey, bucketStart, fact.OrgID, fact.Kind,
		fact.ActorSubject, fact.Feature, fact.ClusterID); err != nil {
		return false, fmt.Errorf("adoption: upsert activity bucket: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE adoption_refresh_state SET repair_pending = TRUE, updated_at = now()
		WHERE id = 1 AND source_watermark IS NOT NULL AND $1 <= source_watermark`, bucketStart); err != nil {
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

// Refresh rebuilds rolling rows without advancing the published watermark.
func (s *Store) Refresh(ctx context.Context, asOf time.Time) error {
	_, err := s.RefreshWithGeneration(ctx, asOf)
	return err
}

// RefreshWithGeneration returns the canonical-fact generation included in the
// rows. Publication succeeds only if that generation is still current.
func (s *Store) RefreshWithGeneration(ctx context.Context, asOf time.Time) (uint64, error) {
	if s == nil || s.database == nil {
		return 0, fmt.Errorf("adoption: database is required")
	}
	asOf = asOf.UTC()
	if _, _, err := WindowBounds(asOf, Window24h); err != nil {
		return 0, err
	}
	var generation uint64
	err := s.database.WithTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `LOCK TABLE adoption_activity_facts IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return fmt.Errorf("adoption: lock facts for consistent refresh: %w", err)
		}
		if err := tx.QueryRow(ctx, `SELECT fact_generation FROM adoption_refresh_state WHERE id=1`).Scan(&generation); err != nil {
			return fmt.Errorf("adoption: read fact generation: %w", err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM adoption_window_members`); err != nil {
			return fmt.Errorf("adoption: reset rolling membership: %w", err)
		}
		for _, window := range []Window{Window24h, Window7d, Window30d} {
			duration, _ := window.Duration()
			start := asOf.Add(-duration)
			if err := refreshWindowMembership(ctx, tx, window, start, asOf); err != nil {
				return err
			}
			if err := refreshOrganizationSnapshots(ctx, tx, window, start, asOf); err != nil {
				return err
			}
			if err := refreshInstanceSnapshot(ctx, tx, window, start, asOf); err != nil {
				return err
			}
		}
		return nil
	})
	return generation, err
}

func refreshWindowMembership(ctx context.Context, tx pgx.Tx, window Window, start, asOf time.Time) error {
	statements := []string{
		`INSERT INTO adoption_window_members
			(scope,org_id,window_key,subject_type,subject_key,feature,bucket_count)
			SELECT 'organization',org_id,$1,'user',actor_subject,'',count(*) FROM (
				SELECT DISTINCT bucket_start,org_id,actor_subject FROM adoption_activity_buckets
				WHERE kind = 'user_activity' AND bucket_start >= $2 AND bucket_start < $3
			) cells GROUP BY org_id,actor_subject`,
		`INSERT INTO adoption_window_members
			(scope,org_id,window_key,subject_type,subject_key,feature,bucket_count)
			SELECT 'instance','',$1,'user',actor_subject,'',count(*) FROM (
				SELECT DISTINCT bucket_start,actor_subject FROM adoption_activity_buckets
				WHERE kind = 'user_activity' AND bucket_start >= $2 AND bucket_start < $3
			) cells GROUP BY actor_subject`,
		`INSERT INTO adoption_window_members
			(scope,org_id,window_key,subject_type,subject_key,feature,bucket_count)
			SELECT 'organization',org_id,$1,'cluster',cluster_id,'',count(*) FROM (
				SELECT DISTINCT bucket_start,org_id,cluster_id FROM adoption_activity_buckets
				WHERE kind = 'managed_operation' AND cluster_id <> '' AND bucket_start >= $2 AND bucket_start < $3
			) cells GROUP BY org_id,cluster_id`,
		`INSERT INTO adoption_window_members
			(scope,org_id,window_key,subject_type,subject_key,feature,bucket_count)
			SELECT 'instance','',$1,'cluster',cluster_id,'',count(*) FROM (
				SELECT DISTINCT bucket_start,cluster_id FROM adoption_activity_buckets
				WHERE kind = 'managed_operation' AND cluster_id <> '' AND bucket_start >= $2 AND bucket_start < $3
			) cells GROUP BY cluster_id`,
	}
	for _, statement := range statements {
		if _, err := tx.Exec(ctx, statement, string(window), start, asOf); err != nil {
			return fmt.Errorf("adoption: refresh %s membership: %w", window, err)
		}
	}
	return nil
}

func refreshOrganizationSnapshots(ctx context.Context, tx pgx.Tx, window Window, start, asOf time.Time) error {
	rows, err := tx.Query(ctx, `SELECT id FROM organizations WHERE status = 'active' ORDER BY id`)
	if err != nil {
		return fmt.Errorf("adoption: list organizations: %w", err)
	}
	var orgIDs []string
	for rows.Next() {
		var orgID string
		if err := rows.Scan(&orgID); err != nil {
			rows.Close()
			return err
		}
		orgIDs = append(orgIDs, orgID)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, orgID := range orgIDs {
		if _, err := tx.Exec(ctx, `INSERT INTO adoption_rolling_aggregates
			(scope,org_id,window_key,as_of,rule_version,active_users,logins,active_organizations,actively_managed_clusters)
			SELECT 'organization',$1,$2,$3,$4,
				(SELECT count(*) FROM adoption_window_members WHERE scope='organization' AND org_id=$1 AND window_key=$2 AND subject_type='user'),
				(SELECT COALESCE(sum(fact_count),0) FROM adoption_activity_buckets WHERE org_id=$1 AND kind='login' AND bucket_start >= $5 AND bucket_start < $3),
				CASE WHEN
					EXISTS(SELECT 1 FROM adoption_window_members WHERE scope='organization' AND org_id=$1 AND window_key=$2 AND subject_type='user')
					OR EXISTS(SELECT 1 FROM adoption_activity_buckets WHERE org_id=$1 AND kind='managed_operation' AND bucket_start >= $5 AND bucket_start < $3)
				THEN 1 ELSE 0 END,
				(SELECT count(*) FROM adoption_window_members WHERE scope='organization' AND org_id=$1 AND window_key=$2 AND subject_type='cluster')
			ON CONFLICT (scope,org_id,window_key,as_of,rule_version) DO UPDATE SET
				active_users=EXCLUDED.active_users,logins=EXCLUDED.logins,
				active_organizations=EXCLUDED.active_organizations,
				actively_managed_clusters=EXCLUDED.actively_managed_clusters`,
			orgID, string(window), asOf, RuleVersion, start); err != nil {
			return fmt.Errorf("adoption: publish %s %s snapshot: %w", orgID, window, err)
		}
	}
	return nil
}

func refreshInstanceSnapshot(ctx context.Context, tx pgx.Tx, window Window, start, asOf time.Time) error {
	if _, err := tx.Exec(ctx, `INSERT INTO adoption_rolling_aggregates
		(scope,org_id,window_key,as_of,rule_version,active_users,logins,active_organizations,actively_managed_clusters)
		SELECT 'instance','',$1,$2,$3,
			(SELECT count(*) FROM adoption_window_members WHERE scope='instance' AND window_key=$1 AND subject_type='user'),
			(SELECT COALESCE(sum(fact_count),0) FROM adoption_activity_buckets WHERE kind='login' AND bucket_start >= $4 AND bucket_start < $2),
			(SELECT count(*) FROM adoption_rolling_aggregates WHERE scope='organization' AND window_key=$1 AND as_of=$2 AND rule_version=$3 AND active_organizations=1),
			(SELECT count(*) FROM adoption_window_members WHERE scope='instance' AND window_key=$1 AND subject_type='cluster')
		ON CONFLICT (scope,org_id,window_key,as_of,rule_version) DO UPDATE SET
			active_users=EXCLUDED.active_users,logins=EXCLUDED.logins,
			active_organizations=EXCLUDED.active_organizations,
			actively_managed_clusters=EXCLUDED.actively_managed_clusters`,
		string(window), asOf, RuleVersion, start); err != nil {
		return fmt.Errorf("adoption: publish instance %s snapshot: %w", window, err)
	}
	return nil
}

func (s *Store) Snapshot(ctx context.Context, scope, orgID string, window Window, asOf time.Time) (RollingAggregate, error) {
	aggregate := RollingAggregate{Scope: scope, OrgID: orgID, Window: window, AsOf: asOf.UTC(), RuleVersion: RuleVersion}
	err := s.database.Pool.QueryRow(ctx, `SELECT active_users,logins,active_organizations,actively_managed_clusters
		FROM adoption_rolling_aggregates
		WHERE scope=$1 AND org_id=$2 AND window_key=$3 AND as_of=$4 AND rule_version=$5`,
		scope, orgID, string(window), asOf.UTC(), RuleVersion).
		Scan(&aggregate.ActiveUsers, &aggregate.Logins, &aggregate.ActiveOrganizations, &aggregate.ActivelyManagedClusters)
	if err != nil {
		return RollingAggregate{}, fmt.Errorf("adoption: read rolling snapshot: %w", err)
	}
	return aggregate, nil
}
