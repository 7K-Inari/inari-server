package adoption

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

var adoptionWindows = []Window{Window24h, Window7d, Window30d}

func snapshotDataComplete(coverageStart, detailFloor *time.Time, windowStart time.Time) bool {
	return coverageStart != nil && !coverageStart.After(windowStart) &&
		(detailFloor == nil || !windowStart.Before(*detailFloor))
}

// Refresh incrementally closes and expires event-time buckets without
// advancing the externally visible freshness watermark.
func (s *Store) Refresh(ctx context.Context, asOf time.Time) error {
	_, err := s.RefreshWithGeneration(ctx, asOf)
	return err
}

// RefreshWithGeneration applies each bucket at most once per window. The
// returned generation lets publication detect only concurrent facts that
// affect the closed asOf window; open-bucket facts do not block publication.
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
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('adoption-projection-maintenance'))`); err != nil {
			return fmt.Errorf("adoption: serialize projection maintenance: %w", err)
		}
		var coverageStart, detailFloor *time.Time
		if err := tx.QueryRow(ctx, `SELECT fact_generation,coverage_start,detail_retention_floor FROM adoption_refresh_state WHERE id=1`).Scan(&generation, &coverageStart, &detailFloor); err != nil {
			return fmt.Errorf("adoption: read refresh generation: %w", err)
		}
		for _, window := range adoptionWindows {
			if err := refreshWindow(ctx, tx, window, asOf, generation, coverageStart, detailFloor); err != nil {
				return err
			}
		}
		if err := repairDirtyWindows(ctx, tx, asOf, generation, coverageStart, detailFloor); err != nil {
			return err
		}
		return nil
	})
	return generation, err
}

func refreshWindow(ctx context.Context, tx pgx.Tx, window Window, asOf time.Time, generation uint64, coverageStart, detailFloor *time.Time) error {
	var previous *time.Time
	var previousGeneration uint64
	if err := tx.QueryRow(ctx, `SELECT last_as_of,last_fact_generation FROM adoption_window_state WHERE window_key=$1`, string(window)).
		Scan(&previous, &previousGeneration); err != nil {
		return fmt.Errorf("adoption: read %s checkpoint: %w", window, err)
	}
	duration, _ := window.Duration()
	start := asOf.Add(-duration)
	if previous != nil && asOf.Before(*previous) {
		// A backwards rebuild starts a new deterministic checkpoint sequence.
		if _, err := tx.Exec(ctx, `DELETE FROM adoption_window_bucket_presence WHERE window_key=$1`, string(window)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM adoption_window_members WHERE window_key=$1`, string(window)); err != nil {
			return err
		}
		previous, previousGeneration = nil, 0
	}
	if previous == nil {
		if _, err := tx.Exec(ctx, `DELETE FROM adoption_window_bucket_presence WHERE window_key=$1`, string(window)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM adoption_window_members WHERE window_key=$1`, string(window)); err != nil {
			return err
		}
		previousGeneration = 0
	} else if previous.Before(asOf) {
		oldStart := previous.Add(-duration)
		if err := expireWindowBuckets(ctx, tx, window, oldStart, start); err != nil {
			return err
		}
	}
	if err := applyNewWindowBuckets(ctx, tx, window, start, asOf, previous, previousGeneration, generation); err != nil {
		return err
	}
	complete := snapshotDataComplete(coverageStart, detailFloor, start)
	if err := publishOrganizationSnapshots(ctx, tx, window, start, asOf, complete, coverageStart); err != nil {
		return err
	}
	if err := publishInstanceSnapshot(ctx, tx, window, start, asOf, complete, coverageStart); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE adoption_window_state SET last_as_of=$2,last_fact_generation=$3,updated_at=now()
		WHERE window_key=$1`, string(window), asOf, generation); err != nil {
		return fmt.Errorf("adoption: persist %s checkpoint: %w", window, err)
	}
	return nil
}

func applyNewWindowBuckets(ctx context.Context, tx pgx.Tx, window Window, start, asOf time.Time, previousAsOf *time.Time, previousGeneration, generation uint64) error {
	checkpoint := time.Time{}
	selection := `SELECT bucket_key,bucket_start FROM adoption_activity_buckets
		WHERE kind IN ('user_activity','managed_operation') AND bucket_start >= $2 AND bucket_start < $3
		  AND last_generation <= $5 AND $4=0 AND $6::timestamptz IS NOT NULL`
	if previousAsOf != nil {
		checkpoint = previousAsOf.UTC()
		selection = `SELECT bucket_key,bucket_start FROM adoption_activity_buckets
			WHERE kind IN ('user_activity','managed_operation') AND bucket_start >= $2 AND bucket_start < $3
			  AND bucket_start >= $6 AND last_generation <= $5
			UNION
			SELECT bucket_key,bucket_start FROM adoption_activity_buckets
			WHERE kind IN ('user_activity','managed_operation') AND bucket_start >= $2 AND bucket_start < $3
			  AND last_generation > $4 AND last_generation <= $5`
	}
	query := fmt.Sprintf(`WITH inserted AS (
		INSERT INTO adoption_window_bucket_presence (window_key,bucket_key,bucket_start)
		SELECT $1,bucket_key,bucket_start FROM (%s) selected
		ON CONFLICT (window_key,bucket_key) DO NOTHING RETURNING bucket_key
	), source AS (
		SELECT b.* FROM adoption_activity_buckets b JOIN inserted i ON i.bucket_key=b.bucket_key
	), transitions AS (
		SELECT 'organization' AS scope,b.org_id,'user' AS subject_type,b.actor_subject AS subject_key FROM source b
			WHERE b.kind='user_activity' AND b.actor_subject<>''
		UNION ALL SELECT 'instance','','user',b.actor_subject FROM source b WHERE b.kind='user_activity' AND b.actor_subject<>''
		UNION ALL SELECT 'organization',b.org_id,'cluster',b.cluster_id FROM source b
			WHERE b.kind='managed_operation' AND b.cluster_id<>''
		UNION ALL SELECT 'instance','','cluster',b.cluster_id FROM source b WHERE b.kind='managed_operation' AND b.cluster_id<>''
	), counts AS (
		SELECT scope,org_id,subject_type,subject_key,count(*) AS n FROM transitions
		GROUP BY scope,org_id,subject_type,subject_key
	)
	INSERT INTO adoption_window_members
		(scope,org_id,window_key,subject_type,subject_key,feature,bucket_count)
	SELECT scope,org_id,$1,subject_type,subject_key,'',n FROM counts
	ON CONFLICT (scope,org_id,window_key,subject_type,subject_key,feature) DO UPDATE SET
		bucket_count=adoption_window_members.bucket_count+EXCLUDED.bucket_count`, selection)
	_, err := tx.Exec(ctx, query, string(window), start, asOf, previousGeneration, generation, checkpoint)
	if err != nil {
		return fmt.Errorf("adoption: apply %s bucket transitions: %w", window, err)
	}
	return nil
}

func expireWindowBuckets(ctx context.Context, tx pgx.Tx, window Window, from, to time.Time) error {
	if !from.Before(to) {
		return nil
	}
	if _, err := tx.Exec(ctx, `WITH expired AS (
		DELETE FROM adoption_window_bucket_presence WHERE window_key=$1 AND bucket_start >= $2 AND bucket_start < $3
		RETURNING bucket_key
	), source AS (
		SELECT b.* FROM adoption_activity_buckets b JOIN expired e ON e.bucket_key=b.bucket_key
	), transitions AS (
		SELECT 'organization' AS scope,b.org_id,'user' AS subject_type,b.actor_subject AS subject_key FROM source b
			WHERE b.kind='user_activity' AND b.actor_subject<>''
		UNION ALL SELECT 'instance','','user',b.actor_subject FROM source b WHERE b.kind='user_activity' AND b.actor_subject<>''
		UNION ALL SELECT 'organization',b.org_id,'cluster',b.cluster_id FROM source b
			WHERE b.kind='managed_operation' AND b.cluster_id<>''
		UNION ALL SELECT 'instance','','cluster',b.cluster_id FROM source b WHERE b.kind='managed_operation' AND b.cluster_id<>''
	), counts AS (
		SELECT scope,org_id,subject_type,subject_key,count(*) AS n FROM transitions GROUP BY scope,org_id,subject_type,subject_key
	)
	UPDATE adoption_window_members m SET bucket_count=m.bucket_count-counts.n FROM counts
	WHERE m.window_key=$1 AND m.scope=counts.scope AND m.org_id=counts.org_id
	  AND m.subject_type=counts.subject_type AND m.subject_key=counts.subject_key`, string(window), from, to); err != nil {
		return fmt.Errorf("adoption: expire %s buckets: %w", window, err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM adoption_window_members WHERE window_key=$1 AND bucket_count<=0`, string(window)); err != nil {
		return err
	}
	return nil
}

func expireBucketKeys(ctx context.Context, tx pgx.Tx, window Window, keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `WITH expired AS (
		DELETE FROM adoption_window_bucket_presence WHERE window_key=$1 AND bucket_key=ANY($2) RETURNING bucket_key
	), source AS (
		SELECT b.* FROM adoption_activity_buckets b JOIN expired e ON e.bucket_key=b.bucket_key
	), transitions AS (
		SELECT 'organization' AS scope,b.org_id,'user' AS subject_type,b.actor_subject AS subject_key FROM source b
			WHERE b.kind='user_activity' AND b.actor_subject<>''
		UNION ALL SELECT 'instance','','user',b.actor_subject FROM source b WHERE b.kind='user_activity' AND b.actor_subject<>''
		UNION ALL SELECT 'organization',b.org_id,'cluster',b.cluster_id FROM source b
			WHERE b.kind='managed_operation' AND b.cluster_id<>''
		UNION ALL SELECT 'instance','','cluster',b.cluster_id FROM source b WHERE b.kind='managed_operation' AND b.cluster_id<>''
	), counts AS (
		SELECT scope,org_id,subject_type,subject_key,count(*) AS n FROM transitions GROUP BY scope,org_id,subject_type,subject_key
	)
	UPDATE adoption_window_members m SET bucket_count=m.bucket_count-counts.n FROM counts
	WHERE m.window_key=$1 AND m.scope=counts.scope AND m.org_id=counts.org_id
	  AND m.subject_type=counts.subject_type AND m.subject_key=counts.subject_key`, string(window), keys); err != nil {
		return fmt.Errorf("adoption: expire retained bucket batch: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM adoption_window_members WHERE window_key=$1 AND bucket_count<=0`, string(window)); err != nil {
		return err
	}
	return nil
}

type repairWindow struct {
	scope, orgID string
	window       Window
	from, to     time.Time
}

func repairDirtyWindows(ctx context.Context, tx pgx.Tx, asOf time.Time, generation uint64, coverageStart, detailFloor *time.Time) error {
	rows, err := tx.Query(ctx, `SELECT scope,org_id,window_key,min(bucket_start),max(bucket_start)
		FROM adoption_repair_windows WHERE fact_generation <= $1
		GROUP BY scope,org_id,window_key ORDER BY scope DESC,org_id,window_key`, generation)
	if err != nil {
		return fmt.Errorf("adoption: list scoped repairs: %w", err)
	}
	repairs := []repairWindow{}
	for rows.Next() {
		var item repairWindow
		if err := rows.Scan(&item.scope, &item.orgID, &item.window, &item.from, &item.to); err != nil {
			rows.Close()
			return err
		}
		repairs = append(repairs, item)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, item := range repairs {
		duration, _ := item.window.Duration()
		start := asOf.Add(-duration)
		if err := rebuildScopedMembership(ctx, tx, item.scope, item.orgID, item.window, start, asOf); err != nil {
			return err
		}
		complete := snapshotDataComplete(coverageStart, detailFloor, start)
		if item.scope == ScopeOrganization {
			if err := publishOrganizationSnapshot(ctx, tx, item.orgID, item.window, start, asOf, complete, coverageStart); err != nil {
				return err
			}
		} else if err := publishInstanceSnapshot(ctx, tx, item.window, start, asOf, complete, coverageStart); err != nil {
			return err
		}
		if err := repairHistoricalSnapshots(ctx, tx, item, asOf, coverageStart, detailFloor); err != nil {
			return err
		}
		if err := repairHistoricalFeatureAndDailyRows(ctx, tx, item, asOf, coverageStart, detailFloor); err != nil {
			return err
		}
	}
	return nil
}

func rebuildScopedMembership(ctx context.Context, tx pgx.Tx, scope, orgID string, window Window, start, asOf time.Time) error {
	if _, err := tx.Exec(ctx, `DELETE FROM adoption_window_members WHERE scope=$1 AND org_id=$2 AND window_key=$3`, scope, orgID, string(window)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `WITH transitions AS (
		SELECT 'user' AS subject_type,actor_subject AS subject_key FROM adoption_activity_buckets
		WHERE kind='user_activity' AND actor_subject<>'' AND bucket_start>=$4 AND bucket_start<$5
		  AND ($1='instance' OR org_id=$2)
		UNION ALL
		SELECT 'cluster',cluster_id FROM adoption_activity_buckets
		WHERE kind='managed_operation' AND cluster_id<>'' AND bucket_start>=$4 AND bucket_start<$5
		  AND ($1='instance' OR org_id=$2)
	), counts AS (
		SELECT subject_type,subject_key,count(*) AS n FROM transitions GROUP BY subject_type,subject_key
	)
	INSERT INTO adoption_window_members
		(scope,org_id,window_key,subject_type,subject_key,feature,bucket_count)
	SELECT $1,$2,$3,subject_type,subject_key,'',n FROM counts`, scope, orgID, string(window), start, asOf); err != nil {
		return fmt.Errorf("adoption: rebuild scoped membership: %w", err)
	}
	return nil
}

func repairHistoricalFeatureAndDailyRows(ctx context.Context, tx pgx.Tx, item repairWindow, asOf time.Time, coverageStart, detailFloor *time.Time) error {
	duration, _ := item.window.Duration()
	if item.scope == ScopeInstance {
		if _, err := tx.Exec(ctx, `UPDATE adoption_feature_daily d SET using_organizations=COALESCE((
			SELECT sum(o.using_organizations) FROM adoption_feature_daily o
			WHERE o.scope='organization' AND o.day=d.day AND o.feature=d.feature AND o.as_of=d.as_of AND o.rule_version=d.rule_version),0)
			WHERE d.scope='instance' AND d.as_of IS NOT NULL AND d.as_of>$1 AND d.day<=$2`, item.from, item.to); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE adoption_feature_rolling i SET
			eligible_organizations=totals.eligible,configured_organizations=totals.configured,using_organizations=totals.using,
			complete=totals.complete,coverage_start=totals.coverage_start
		FROM (
			SELECT window_key,feature,as_of,rule_version,sum(eligible_organizations) AS eligible,
				sum(configured_organizations) AS configured,sum(using_organizations) AS using,
				bool_and(complete) AS complete,max(coverage_start) AS coverage_start
			FROM adoption_feature_rolling WHERE scope='organization'
			GROUP BY window_key,feature,as_of,rule_version
		) totals
		WHERE i.scope='instance' AND i.org_id='' AND i.window_key=totals.window_key AND i.feature=totals.feature
			AND i.as_of=totals.as_of AND i.rule_version=totals.rule_version AND i.rule_version=$1 AND i.window_key=$2
			AND i.as_of<$3 AND i.as_of>$4 AND i.as_of<=$5`, RuleVersion, string(item.window), asOf, item.from, item.to.Add(duration))
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE adoption_feature_rolling f SET
		using_organizations=CASE WHEN f.eligible_organizations>0 AND EXISTS(
			SELECT 1 FROM adoption_activity_buckets b WHERE b.org_id=f.org_id AND b.feature=f.feature
				AND b.bucket_start>=f.as_of-$7::interval AND b.bucket_start<f.as_of) THEN 1 ELSE 0 END,
		complete=$5::timestamptz IS NOT NULL AND $5::timestamptz<=f.as_of-$7::interval
			AND ($6::timestamptz IS NULL OR f.as_of-$7::interval>=$6::timestamptz),coverage_start=$5
		WHERE f.scope='organization' AND f.org_id=$8 AND f.window_key=$9 AND f.rule_version=$1
			AND f.as_of<$2 AND f.as_of>$3 AND f.as_of<=$4`, RuleVersion, asOf, item.from, item.to.Add(duration), coverageStart, detailFloor,
		fmt.Sprintf("%d hours", int64(duration/time.Hour)), item.orgID, string(item.window)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE adoption_org_daily d SET
		active_users=(SELECT count(DISTINCT actor_subject) FROM adoption_activity_buckets b
			WHERE b.org_id=d.org_id AND b.kind='user_activity' AND b.bucket_start>=d.day AND b.bucket_start<d.as_of),
		logins=(SELECT COALESCE(sum(fact_count),0) FROM adoption_activity_buckets b
			WHERE b.org_id=d.org_id AND b.kind='login' AND b.bucket_start>=d.day AND b.bucket_start<d.as_of),
		active_organization=EXISTS(SELECT 1 FROM adoption_activity_buckets b
			WHERE b.org_id=d.org_id AND b.kind IN ('user_activity','managed_operation') AND b.bucket_start>=d.day AND b.bucket_start<d.as_of),
		actively_managed_clusters=(SELECT count(DISTINCT cluster_id) FROM adoption_activity_buckets b
			WHERE b.org_id=d.org_id AND b.kind='managed_operation' AND b.cluster_id<>'' AND b.bucket_start>=d.day AND b.bucket_start<d.as_of)
		WHERE d.org_id=$1 AND d.as_of IS NOT NULL AND d.as_of>$2 AND d.day<=$3`, item.orgID, item.from, item.to); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE adoption_feature_daily d SET using_organizations=CASE WHEN
		d.eligible_organizations>0 AND EXISTS(SELECT 1 FROM adoption_activity_buckets b
			WHERE b.org_id=d.org_id AND b.feature=d.feature AND b.bucket_start>=d.day AND b.bucket_start<d.as_of)
		THEN 1 ELSE 0 END
		WHERE d.scope='organization' AND d.org_id=$1 AND d.as_of IS NOT NULL AND d.as_of>$2 AND d.day<=$3`, item.orgID, item.from, item.to); err != nil {
		return err
	}
	return nil
}

func publishOrganizationSnapshots(ctx context.Context, tx pgx.Tx, window Window, start, asOf time.Time, complete bool, coverageStart *time.Time) error {
	_, err := tx.Exec(ctx, `WITH users AS (
		SELECT org_id,count(*) AS n FROM adoption_window_members WHERE scope='organization' AND window_key=$1 AND subject_type='user' GROUP BY org_id
	), clusters AS (
		SELECT org_id,count(*) AS n FROM adoption_window_members WHERE scope='organization' AND window_key=$1 AND subject_type='cluster' GROUP BY org_id
	), logins AS (
		SELECT org_id,sum(fact_count) AS n FROM adoption_activity_buckets WHERE kind='login' AND bucket_start >= $2 AND bucket_start < $3 GROUP BY org_id
	), managed AS (
		SELECT DISTINCT org_id FROM adoption_activity_buckets WHERE kind='managed_operation' AND bucket_start >= $2 AND bucket_start < $3
	)
	INSERT INTO adoption_rolling_aggregates
		(scope,org_id,window_key,as_of,rule_version,active_users,logins,active_organizations,actively_managed_clusters,complete,coverage_start)
	SELECT 'organization',o.id,$1,$3,$4,COALESCE(users.n,0),COALESCE(logins.n,0),
		CASE WHEN COALESCE(users.n,0)>0 OR managed.org_id IS NOT NULL THEN 1 ELSE 0 END,COALESCE(clusters.n,0),$5,$6
	FROM organizations o LEFT JOIN users ON users.org_id=o.id LEFT JOIN clusters ON clusters.org_id=o.id
		LEFT JOIN logins ON logins.org_id=o.id LEFT JOIN managed ON managed.org_id=o.id
	WHERE o.status='active'
	ON CONFLICT (scope,org_id,window_key,as_of,rule_version) DO UPDATE SET
		active_users=EXCLUDED.active_users,logins=EXCLUDED.logins,active_organizations=EXCLUDED.active_organizations,
		actively_managed_clusters=EXCLUDED.actively_managed_clusters,complete=EXCLUDED.complete,coverage_start=EXCLUDED.coverage_start`,
		string(window), start, asOf, RuleVersion, complete, coverageStart)
	if err != nil {
		return fmt.Errorf("adoption: publish %s organization snapshots: %w", window, err)
	}
	return nil
}

func publishOrganizationSnapshot(ctx context.Context, tx pgx.Tx, orgID string, window Window, start, asOf time.Time, complete bool, coverageStart *time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO adoption_rolling_aggregates
		(scope,org_id,window_key,as_of,rule_version,active_users,logins,active_organizations,actively_managed_clusters,complete,coverage_start)
	SELECT 'organization',$1,$2,$3,$4,
		(SELECT count(DISTINCT actor_subject) FROM adoption_activity_buckets WHERE org_id=$1 AND kind='user_activity' AND bucket_start >= $5 AND bucket_start < $3),
		(SELECT COALESCE(sum(fact_count),0) FROM adoption_activity_buckets WHERE org_id=$1 AND kind='login' AND bucket_start >= $5 AND bucket_start < $3),
		CASE WHEN EXISTS(SELECT 1 FROM adoption_activity_buckets WHERE org_id=$1 AND kind IN ('user_activity','managed_operation') AND bucket_start >= $5 AND bucket_start < $3)
			THEN 1 ELSE 0 END,
		(SELECT count(DISTINCT cluster_id) FROM adoption_activity_buckets WHERE org_id=$1 AND kind='managed_operation' AND cluster_id<>'' AND bucket_start >= $5 AND bucket_start < $3),$6,$7
	WHERE EXISTS(SELECT 1 FROM organizations o WHERE o.id=$1 AND o.status='active')
	ON CONFLICT (scope,org_id,window_key,as_of,rule_version) DO UPDATE SET
		active_users=EXCLUDED.active_users,logins=EXCLUDED.logins,active_organizations=EXCLUDED.active_organizations,
		actively_managed_clusters=EXCLUDED.actively_managed_clusters,complete=EXCLUDED.complete,coverage_start=EXCLUDED.coverage_start`,
		orgID, string(window), asOf, RuleVersion, start, complete, coverageStart)
	return err
}

func publishInstanceSnapshot(ctx context.Context, tx pgx.Tx, window Window, start, asOf time.Time, complete bool, coverageStart *time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO adoption_rolling_aggregates
		(scope,org_id,window_key,as_of,rule_version,active_users,logins,active_organizations,actively_managed_clusters,complete,coverage_start)
	SELECT 'instance','',$1,$2,$3,
		(SELECT count(*) FROM adoption_window_members WHERE scope='instance' AND window_key=$1 AND subject_type='user'),
		(SELECT COALESCE(sum(fact_count),0) FROM adoption_activity_buckets WHERE kind='login' AND bucket_start >= $4 AND bucket_start < $2),
		(SELECT count(*) FROM adoption_rolling_aggregates WHERE scope='organization' AND window_key=$1 AND as_of=$2 AND rule_version=$3 AND active_organizations=1),
		(SELECT count(*) FROM adoption_window_members WHERE scope='instance' AND window_key=$1 AND subject_type='cluster'),$5,$6
	ON CONFLICT (scope,org_id,window_key,as_of,rule_version) DO UPDATE SET
		active_users=EXCLUDED.active_users,logins=EXCLUDED.logins,active_organizations=EXCLUDED.active_organizations,
		actively_managed_clusters=EXCLUDED.actively_managed_clusters,complete=EXCLUDED.complete,coverage_start=EXCLUDED.coverage_start`,
		string(window), asOf, RuleVersion, start, complete, coverageStart)
	if err != nil {
		return fmt.Errorf("adoption: publish %s instance snapshot: %w", window, err)
	}
	return nil
}

func publishHistoricalInstanceSnapshot(ctx context.Context, tx pgx.Tx, window Window, start, asOf time.Time, complete bool, coverageStart *time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO adoption_rolling_aggregates
		(scope,org_id,window_key,as_of,rule_version,active_users,logins,active_organizations,actively_managed_clusters,complete,coverage_start)
	SELECT 'instance','',$1,$2,$3,
		(SELECT count(DISTINCT actor_subject) FROM adoption_activity_buckets WHERE kind='user_activity' AND bucket_start >= $4 AND bucket_start < $2),
		(SELECT COALESCE(sum(fact_count),0) FROM adoption_activity_buckets WHERE kind='login' AND bucket_start >= $4 AND bucket_start < $2),
		(SELECT count(*) FROM adoption_rolling_aggregates WHERE scope='organization' AND window_key=$1 AND as_of=$2 AND rule_version=$3 AND active_organizations=1),
		(SELECT count(DISTINCT cluster_id) FROM adoption_activity_buckets WHERE kind='managed_operation' AND cluster_id<>'' AND bucket_start >= $4 AND bucket_start < $2),$5,$6
	ON CONFLICT (scope,org_id,window_key,as_of,rule_version) DO UPDATE SET
		active_users=EXCLUDED.active_users,logins=EXCLUDED.logins,active_organizations=EXCLUDED.active_organizations,
		actively_managed_clusters=EXCLUDED.actively_managed_clusters,complete=EXCLUDED.complete,coverage_start=EXCLUDED.coverage_start`,
		string(window), asOf, RuleVersion, start, complete, coverageStart)
	return err
}

// repairHistoricalSnapshots recomputes only rows whose equivalent window
// overlaps the late bucket range. Current membership remains checkpointed.
func repairHistoricalSnapshots(ctx context.Context, tx pgx.Tx, item repairWindow, asOf time.Time, coverageStart, detailFloor *time.Time) error {
	duration, _ := item.window.Duration()
	rows, err := tx.Query(ctx, `SELECT as_of FROM adoption_rolling_aggregates
		WHERE scope=$1 AND org_id=$2 AND window_key=$3 AND rule_version=$4 AND as_of<$5
		  AND as_of>$6 AND as_of<=$7`, item.scope, item.orgID, string(item.window), RuleVersion, asOf, item.from, item.to.Add(duration))
	if err != nil {
		return err
	}
	var timestamps []time.Time
	for rows.Next() {
		var value time.Time
		if err := rows.Scan(&value); err != nil {
			rows.Close()
			return err
		}
		timestamps = append(timestamps, value)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, previous := range timestamps {
		start := previous.Add(-duration)
		complete := snapshotDataComplete(coverageStart, detailFloor, start)
		if item.scope == ScopeOrganization {
			if err := publishOrganizationSnapshot(ctx, tx, item.orgID, item.window, start, previous, complete, coverageStart); err != nil {
				return err
			}
		} else if err := publishHistoricalInstanceSnapshot(ctx, tx, item.window, start, previous, complete, coverageStart); err != nil {
			return err
		}
	}
	return nil
}
