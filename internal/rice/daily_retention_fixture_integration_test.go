//go:build integration

package rice

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/adoption"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
)

const scaleRetentionDays = `
	WITH days AS (
		SELECT ((date_trunc('month',$1::timestamptz)::date - interval '12 months')::date + (g||' months')::interval)::date AS day FROM generate_series(0,12) g
	), orgs AS (
		SELECT 'org:scale-'||lpad(g::text,3,'0') AS id FROM generate_series(0,99) g
	)`

func seedScaleRetentionEnrichment(ctx context.Context, database *db.DB, asOf time.Time, count int) error {
	cutoff := adoption.BucketStart(asOf.Add(-35 * 24 * time.Hour))
	for _, item := range []struct {
		prefix   string
		occurred time.Time
	}{
		{prefix: "expired", occurred: cutoff.Add(-time.Nanosecond)},
		{prefix: "boundary", occurred: cutoff},
	} {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO adoption_activity_facts
			(fact_key,org_id,actor_subject,kind,occurred_at,source,source_reference,attribution_source,rule_version)
			SELECT 'retention:'||$1||':'||g,'org:scale-096','retention-'||$1||'-'||g,'user_activity',$2,'server_activity',
				'retention:'||$1||':'||g,'authenticated_resource_ownership',$3 FROM generate_series(0,$4-1) g`, item.prefix, item.occurred, adoption.RuleVersion, count); err != nil {
			return err
		}
	}
	daysWithExpired := `
		WITH days AS (
			SELECT ((date_trunc('month',$1::timestamptz)::date - interval '12 months')::date + (g||' months')::interval)::date AS day FROM generate_series(0,12) g
			UNION ALL SELECT ((date_trunc('month',$1::timestamptz)::date - interval '12 months')::date - 1) FROM generate_series(0,0)
		), orgs AS (SELECT 'org:scale-'||lpad(g::text,3,'0') AS id FROM generate_series(0,99) g)`
	if _, err := database.Pool.Exec(ctx, daysWithExpired+`
		INSERT INTO adoption_org_daily (day,org_id,rule_version,active_users,logins,active_organization,actively_managed_clusters)
		SELECT days.day,orgs.id,$2,0,0,false,0 FROM days CROSS JOIN orgs
		ON CONFLICT (org_id,day,rule_version) DO NOTHING`, asOf, adoption.RuleVersion); err != nil {
		return err
	}
	_, err := database.Pool.Exec(ctx, daysWithExpired+`
		, scopes(scope,org_id) AS (SELECT 'organization',id FROM orgs UNION ALL SELECT 'instance',''), features(feature) AS (VALUES ('deployments'),('approvals'),('fleet_rollouts'))
		INSERT INTO adoption_feature_daily (day,scope,org_id,feature,rule_version,eligible_organizations,configured_organizations,using_organizations)
		SELECT days.day,scopes.scope,scopes.org_id,features.feature,$2,0,0,0 FROM days CROSS JOIN scopes CROSS JOIN features
		ON CONFLICT (scope,org_id,feature,day,rule_version) DO NOTHING`, asOf, adoption.RuleVersion)
	return err
}

type scaleDailyRetentionSurvival struct {
	OrganizationExpected int64
	OrganizationRetained int64
	FeatureExpected      int64
	FeatureRetained      int64
	BoundaryRetained     int64
	ExpiredDaily         int64
}

// verifyScaleDailyRetention derives every required primary key independently
// and fails when any current/previous-12-month or exact-cutoff row is missing.
func verifyScaleDailyRetention(ctx context.Context, database *db.DB, asOf time.Time) (scaleDailyRetentionSurvival, error) {
	result := scaleDailyRetentionSurvival{}
	if err := database.Pool.QueryRow(ctx, scaleRetentionDays+`, expected AS (SELECT days.day,orgs.id FROM days CROSS JOIN orgs)
		SELECT (SELECT count(*) FROM expected),
			(SELECT count(d.day) FROM expected e JOIN adoption_org_daily d ON d.day=e.day AND d.org_id=e.id AND d.rule_version=$2),
			(SELECT count(d.day) FROM expected e JOIN adoption_org_daily d ON d.day=e.day AND d.org_id=e.id AND d.rule_version=$2
				WHERE e.day=(date_trunc('month',$1::timestamptz)::date - interval '12 months')::date),
			(SELECT count(*) FROM adoption_org_daily d WHERE d.day<(date_trunc('month',$1::timestamptz)::date - interval '12 months')::date)`, asOf, adoption.RuleVersion).
		Scan(&result.OrganizationExpected, &result.OrganizationRetained, &result.BoundaryRetained, &result.ExpiredDaily); err != nil {
		return result, err
	}
	var featureBoundary, expiredFeature int64
	if err := database.Pool.QueryRow(ctx, scaleRetentionDays+`, scopes(scope,org_id) AS (SELECT 'organization',id FROM orgs UNION ALL SELECT 'instance',''),
		features(feature) AS (VALUES ('deployments'),('approvals'),('fleet_rollouts')),
		expected AS (SELECT days.day,scopes.scope,scopes.org_id,features.feature FROM days CROSS JOIN scopes CROSS JOIN features)
		SELECT (SELECT count(*) FROM expected),
			(SELECT count(d.day) FROM expected e JOIN adoption_feature_daily d ON d.day=e.day AND d.scope=e.scope AND d.org_id=e.org_id AND d.feature=e.feature AND d.rule_version=$2),
			(SELECT count(d.day) FROM expected e JOIN adoption_feature_daily d ON d.day=e.day AND d.scope=e.scope AND d.org_id=e.org_id AND d.feature=e.feature AND d.rule_version=$2
				WHERE e.day=(date_trunc('month',$1::timestamptz)::date - interval '12 months')::date),
			(SELECT count(*) FROM adoption_feature_daily d WHERE d.day<(date_trunc('month',$1::timestamptz)::date - interval '12 months')::date)`, asOf, adoption.RuleVersion).
		Scan(&result.FeatureExpected, &result.FeatureRetained, &featureBoundary, &expiredFeature); err != nil {
		return result, err
	}
	result.BoundaryRetained += featureBoundary
	result.ExpiredDaily += expiredFeature
	if result.OrganizationExpected != 1300 || result.OrganizationRetained != result.OrganizationExpected ||
		result.FeatureExpected != 3939 || result.FeatureRetained != result.FeatureExpected || result.BoundaryRetained != 403 || result.ExpiredDaily != 0 {
		return result, fmt.Errorf("daily retention survival = %+v, want org 1300/1300, feature 3939/3939, boundary 403, expired 0", result)
	}
	return result, nil
}

func TestDailyRetentionFixtureDetectsRetainedRowDeletion(t *testing.T) {
	for _, test := range []struct {
		name string
		sql  string
	}{
		{name: "organization daily", sql: `DELETE FROM adoption_org_daily WHERE day=(date_trunc('month',$1::timestamptz)::date - interval '12 months')::date AND org_id='org:scale-000'`},
		{name: "instance feature daily", sql: `DELETE FROM adoption_feature_daily WHERE day=(date_trunc('month',$1::timestamptz)::date - interval '12 months')::date AND scope='instance' AND org_id='' AND feature='deployments'`},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			pg, err := testutil.SharedPostgres(ctx)
			if err != nil {
				t.Skipf("testcontainers unavailable: %v", err)
			}
			database, err := testdb.NewDatabase(t, pg)
			if err != nil {
				t.Fatal(err)
			}
			asOf := time.Date(2027, time.January, 15, 12, 5, 0, 0, time.UTC)
			if err := seedScaleRetentionEnrichment(ctx, database, asOf, 2); err != nil {
				t.Fatal(err)
			}
			for iterations := 0; iterations < 100; iterations++ {
				result, err := adoption.NewStore(database).PruneRetention(ctx, asOf, 500)
				if err != nil {
					t.Fatal(err)
				}
				if result.Processed == 0 {
					break
				}
			}
			if _, err := verifyScaleDailyRetention(ctx, database, asOf); err != nil {
				t.Fatalf("valid retention fixture rejected: %v", err)
			}
			if _, err := database.Pool.Exec(ctx, test.sql, asOf); err != nil {
				t.Fatal(err)
			}
			if _, err := verifyScaleDailyRetention(ctx, database, asOf); err == nil {
				t.Fatal("deleting a retained daily row was not detected")
			}
		})
	}
}
