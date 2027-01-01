//go:build integration

package adoption

import (
	"context"
	"testing"
	"time"
)

func TestOrganizationDailyRangeLeavesOtherScopesUntouched(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	day := time.Date(2026, time.January, 13, 0, 0, 0, 0, time.UTC)
	if _, err := store.database.Pool.Exec(ctx, `INSERT INTO adoption_org_daily
		(day,org_id,rule_version,active_users,logins,active_organization,actively_managed_clusters)
		VALUES ($1,'org:b',$2,7,0,true,0)`, day, RuleVersion); err != nil {
		t.Fatal(err)
	}
	if _, err := store.database.Pool.Exec(ctx, `INSERT INTO adoption_feature_daily
		(day,scope,org_id,feature,rule_version,eligible_organizations,configured_organizations,using_organizations)
		VALUES ($1,'instance','','deployments',$2,7,7,7)`, day, RuleVersion); err != nil {
		t.Fatal(err)
	}
	states := []FeatureState{
		{OrgID: "org:a", Feature: FeatureDeployments, Enabled: true, Configured: true},
		{OrgID: "org:b", Feature: FeatureDeployments, Enabled: true, Configured: true},
	}
	if err := store.PublishOrganizationDailyRange(ctx, day, day.Add(24*time.Hour), "org:a", states); err != nil {
		t.Fatal(err)
	}
	var otherUsers, instanceEligible int64
	if err := store.database.Pool.QueryRow(ctx, `SELECT
		(SELECT active_users FROM adoption_org_daily WHERE org_id='org:b' AND day=$1 AND rule_version=$2),
		(SELECT eligible_organizations FROM adoption_feature_daily WHERE scope='instance' AND org_id='' AND feature='deployments' AND day=$1 AND rule_version=$2)`,
		day, RuleVersion).Scan(&otherUsers, &instanceEligible); err != nil {
		t.Fatal(err)
	}
	if otherUsers != 7 || instanceEligible != 7 {
		t.Errorf("organization-scoped backfill changed unrelated rows: orgB=%d instance=%d", otherUsers, instanceEligible)
	}
}
