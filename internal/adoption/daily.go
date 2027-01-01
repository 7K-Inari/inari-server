package adoption

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// PublishDaily writes de-identified current UTC-day aggregates. Repeated
// refreshes replace the same day/version rows, so late facts are deterministic.
func (s *Store) PublishDaily(ctx context.Context, asOf time.Time, states []FeatureState) error {
	asOf = asOf.UTC()
	if _, _, err := WindowBounds(asOf, Window24h); err != nil {
		return err
	}
	day := time.Date(asOf.Year(), asOf.Month(), asOf.Day(), 0, 0, 0, 0, time.UTC)
	return s.publishDailyWindow(ctx, day, asOf, states, true)
}

func (s *Store) publishDailyWindow(ctx context.Context, day, asOf time.Time, states []FeatureState, includeInstance bool) error {
	day = day.UTC()
	asOf = asOf.UTC()
	if day.IsZero() || !asOf.After(day) || asOf.After(day.AddDate(0, 0, 1)) || !asOf.Truncate(5*time.Minute).Equal(asOf) {
		return fmt.Errorf("adoption: invalid daily row/cutoff boundaries")
	}
	organizations := map[string]bool{}
	features := map[string]bool{}
	for _, state := range states {
		organizations[state.OrgID] = true
		features[state.Feature] = true
	}
	return s.database.WithTx(ctx, func(tx pgx.Tx) error {
		for orgID := range organizations {
			if _, err := tx.Exec(ctx, `INSERT INTO adoption_org_daily
				(day,org_id,rule_version,as_of,active_users,logins,active_organization,actively_managed_clusters)
				SELECT $1::date,$2,$3,$4,
					(SELECT count(DISTINCT actor_subject) FROM adoption_activity_buckets WHERE org_id=$2 AND kind='user_activity' AND bucket_start >= $1 AND bucket_start < $4),
					(SELECT COALESCE(sum(fact_count),0) FROM adoption_activity_buckets WHERE org_id=$2 AND kind='login' AND bucket_start >= $1 AND bucket_start < $4),
					EXISTS(SELECT 1 FROM adoption_activity_buckets WHERE org_id=$2 AND kind IN ('user_activity','managed_operation') AND bucket_start >= $1 AND bucket_start < $4),
					(SELECT count(DISTINCT cluster_id) FROM adoption_activity_buckets WHERE org_id=$2 AND kind='managed_operation' AND cluster_id<>'' AND bucket_start >= $1 AND bucket_start < $4)
				ON CONFLICT (org_id,day,rule_version) DO UPDATE SET
					as_of=EXCLUDED.as_of,active_users=EXCLUDED.active_users,logins=EXCLUDED.logins,active_organization=EXCLUDED.active_organization,
					actively_managed_clusters=EXCLUDED.actively_managed_clusters`, day, orgID, RuleVersion, asOf); err != nil {
				return fmt.Errorf("adoption: publish daily organization: %w", err)
			}
		}
		for _, state := range states {
			used := false
			if state.Enabled {
				if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM adoption_activity_buckets
					WHERE org_id=$1 AND feature=$2 AND bucket_start >= $3 AND bucket_start < $4)`, state.OrgID, state.Feature, day, asOf).Scan(&used); err != nil {
					return err
				}
			}
			eligible, configured, using := int64(0), int64(0), int64(0)
			if state.Enabled {
				eligible = 1
				if state.Configured {
					configured = 1
				}
				if used {
					using = 1
				}
			}
			if _, err := tx.Exec(ctx, `INSERT INTO adoption_feature_daily
				(day,scope,org_id,feature,rule_version,as_of,eligible_organizations,configured_organizations,using_organizations)
				VALUES ($1::date,'organization',$2,$3,$4,$5,$6,$7,$8)
				ON CONFLICT (scope,org_id,feature,day,rule_version) DO UPDATE SET
					as_of=EXCLUDED.as_of,eligible_organizations=EXCLUDED.eligible_organizations,configured_organizations=EXCLUDED.configured_organizations,
					using_organizations=EXCLUDED.using_organizations`, day, state.OrgID, state.Feature, RuleVersion, asOf, eligible, configured, using); err != nil {
				return fmt.Errorf("adoption: publish daily organization feature: %w", err)
			}
		}
		if includeInstance {
			for feature := range features {
				if _, err := tx.Exec(ctx, `INSERT INTO adoption_feature_daily
				(day,scope,org_id,feature,rule_version,as_of,eligible_organizations,configured_organizations,using_organizations)
				SELECT $1::date,'instance','',$2,$3,$4,COALESCE(sum(eligible_organizations),0),
					COALESCE(sum(configured_organizations),0),COALESCE(sum(using_organizations),0)
				FROM adoption_feature_daily WHERE scope='organization' AND feature=$2 AND day=$1::date AND rule_version=$3
				ON CONFLICT (scope,org_id,feature,day,rule_version) DO UPDATE SET
					as_of=EXCLUDED.as_of,eligible_organizations=EXCLUDED.eligible_organizations,configured_organizations=EXCLUDED.configured_organizations,
					using_organizations=EXCLUDED.using_organizations`, day, feature, RuleVersion, asOf); err != nil {
					return fmt.Errorf("adoption: publish daily instance feature: %w", err)
				}
			}
		}
		return nil
	})
}

func (s *Store) PublishDailyRange(ctx context.Context, from, to time.Time, states []FeatureState) error {
	return s.publishDailyRange(ctx, from, to, states, true)
}

func (s *Store) PublishOrganizationDailyRange(ctx context.Context, from, to time.Time, orgID string, states []FeatureState) error {
	filtered := []FeatureState{}
	for _, state := range states {
		if state.OrgID == orgID {
			filtered = append(filtered, state)
		}
	}
	if orgID == "" || len(filtered) == 0 {
		return fmt.Errorf("adoption: organization daily range requires matching feature states")
	}
	return s.publishDailyRange(ctx, from, to, filtered, false)
}

func (s *Store) publishDailyRange(ctx context.Context, from, to time.Time, states []FeatureState, includeInstance bool) error {
	from, to = from.UTC(), to.UTC()
	if from.IsZero() || to.IsZero() || !from.Before(to) || from.Before(to.AddDate(0, -13, 0)) {
		return fmt.Errorf("adoption: daily range must be bounded and no wider than 13 calendar months")
	}
	// states are the caller's explicit eligibility/configuration evaluation
	// snapshot; historical feature use is always recomputed from canonical facts.
	for day := time.Date(from.Year(), from.Month(), from.Day(), 0, 0, 0, 0, time.UTC); day.Before(to); {
		next := day.AddDate(0, 0, 1)
		asOf := next
		if asOf.After(to) {
			asOf = BucketStart(to)
		}
		if asOf.After(day) {
			if err := s.publishDailyWindow(ctx, day, asOf, states, includeInstance); err != nil {
				return err
			}
		}
		day = next
	}
	return nil
}
