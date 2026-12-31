//go:build integration

package adoption

import (
	"context"
	"testing"
	"time"
)

func TestPublishDailyWritesDeidentifiedOrganizationAndFeatureAggregates(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	asOf := time.Date(2026, time.January, 15, 12, 5, 0, 0, time.UTC)
	dayStart := time.Date(2026, time.January, 15, 0, 0, 0, 0, time.UTC)
	for _, fact := range []Fact{
		{Key: "daily-user", OrgID: "org:a", ActorSubject: "daily-user", Kind: FactUserActivity, OccurredAt: dayStart.Add(time.Hour), Source: "server_activity", SourceReference: "daily-user", AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion},
		{Key: "daily-login", OrgID: "org:a", ActorSubject: "daily-user", Kind: FactLogin, OccurredAt: dayStart.Add(time.Hour), Source: "server_activity", SourceReference: "daily-login", AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion},
		{Key: "daily-deploy", OrgID: "org:a", Kind: FactManagedOperation, Feature: FeatureDeployments, ClusterID: "cluster-a", OccurredAt: dayStart.Add(2 * time.Hour), Source: "outbox", SourceReference: "daily-deploy", AttributionSource: "outbox_workflow_ownership", RuleVersion: RuleVersion},
	} {
		if _, err := store.RecordFact(ctx, fact); err != nil {
			t.Fatal(err)
		}
	}
	states := []FeatureState{
		{OrgID: "org:a", Feature: FeatureDeployments, Enabled: true, Configured: true},
		{OrgID: "org:b", Feature: FeatureDeployments, Enabled: true, Configured: false},
	}
	if err := store.PublishDaily(ctx, asOf, states); err != nil {
		t.Fatal(err)
	}
	var users, logins, clusters int64
	var active bool
	if err := store.database.Pool.QueryRow(ctx, `SELECT active_users,logins,active_organization,actively_managed_clusters
		FROM adoption_org_daily WHERE org_id='org:a' AND day=$1 AND rule_version=$2`, dayStart, RuleVersion).
		Scan(&users, &logins, &active, &clusters); err != nil {
		t.Fatal(err)
	}
	if users != 1 || logins != 1 || !active || clusters != 1 {
		t.Errorf("daily org = users %d logins %d active %t clusters %d, want 1/1/true/1", users, logins, active, clusters)
	}
	for _, assertion := range []struct {
		scope, orgID    string
		eligible, using int64
	}{{ScopeOrganization, "org:a", 1, 1}, {ScopeInstance, "", 2, 1}} {
		var eligible, using int64
		if err := store.database.Pool.QueryRow(ctx, `SELECT eligible_organizations,using_organizations FROM adoption_feature_daily
			WHERE scope=$1 AND org_id=$2 AND feature='deployments' AND day=$3 AND rule_version=$4`, assertion.scope, assertion.orgID, dayStart, RuleVersion).
			Scan(&eligible, &using); err != nil {
			t.Fatal(err)
		}
		if eligible != assertion.eligible || using != assertion.using {
			t.Errorf("daily feature %s/%s = %d/%d, want %d/%d", assertion.scope, assertion.orgID, eligible, using, assertion.eligible, assertion.using)
		}
	}
	var identityColumns int
	if err := store.database.Pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns
		WHERE table_name='adoption_org_daily' AND column_name IN ('actor_subject','subject_key','email')`).Scan(&identityColumns); err != nil {
		t.Fatal(err)
	}
	if identityColumns != 0 {
		t.Error("daily organization table contains user-identifying columns")
	}
}
