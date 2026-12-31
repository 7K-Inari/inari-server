//go:build integration

package adoption

import (
	"context"
	"testing"
	"time"
)

func TestFeatureEligibilityConfigurationAndUseStayIndependent(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	asOf := time.Date(2026, time.January, 15, 12, 5, 0, 0, time.UTC)
	facts := []Fact{
		{Key: "deploy:a", OrgID: "org:a", Kind: FactManagedOperation, Feature: FeatureDeployments, ClusterID: "cluster-a", OccurredAt: asOf.Add(-time.Hour), Source: "outbox", SourceReference: "deploy-a", AttributionSource: "outbox_workflow_ownership", RuleVersion: RuleVersion},
		{Key: "approval:b", OrgID: "org:b", ActorSubject: "approver-b", Kind: FactUserActivity, Feature: FeatureApprovals, OccurredAt: asOf.Add(-time.Hour), Source: "audit_hot", SourceReference: "approval-b", AttributionSource: "audit_event_time_ownership", RuleVersion: RuleVersion},
	}
	for _, fact := range facts {
		if _, err := store.RecordFact(ctx, fact); err != nil {
			t.Fatal(err)
		}
	}
	states := []FeatureState{
		{OrgID: "org:a", Feature: FeatureDeployments, Enabled: true, Configured: false},
		{OrgID: "org:b", Feature: FeatureDeployments, Enabled: true, Configured: true},
		{OrgID: "org:a", Feature: FeatureApprovals, Enabled: true, Configured: true},
		{OrgID: "org:b", Feature: FeatureApprovals, Enabled: false, Configured: true},
		{OrgID: "org:a", Feature: FeatureFleetRollouts, Enabled: false, Configured: false},
		{OrgID: "org:b", Feature: FeatureFleetRollouts, Enabled: false, Configured: true},
	}
	if err := store.PublishFeatureStates(ctx, asOf, states); err != nil {
		t.Fatal(err)
	}
	assertions := []struct {
		scope, orgID, feature       string
		eligible, configured, using int64
	}{
		{ScopeOrganization, "org:a", FeatureDeployments, 1, 0, 1},
		{ScopeOrganization, "org:b", FeatureDeployments, 1, 1, 0},
		{ScopeInstance, "", FeatureDeployments, 2, 1, 1},
		{ScopeInstance, "", FeatureApprovals, 1, 1, 0},
		{ScopeOrganization, "org:b", FeatureApprovals, 0, 0, 0},
		{ScopeInstance, "", FeatureFleetRollouts, 0, 0, 0},
	}
	for _, assertion := range assertions {
		got, err := store.FeatureSnapshot(ctx, assertion.scope, assertion.orgID, assertion.feature, Window24h, asOf)
		if err != nil {
			t.Fatal(err)
		}
		if got.EligibleOrganizations != assertion.eligible || got.ConfiguredOrganizations != assertion.configured || got.UsingOrganizations != assertion.using {
			t.Errorf("FeatureSnapshot(%s,%s,%s) = %+v, want %d/%d/%d", assertion.scope, assertion.orgID, assertion.feature, got, assertion.eligible, assertion.configured, assertion.using)
		}
	}
}

func TestCurrentClusterStatesAreReadOnDemand(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	observedAt := time.Date(2026, time.January, 15, 12, 5, 0, 0, time.UTC)
	if _, err := store.database.Pool.Exec(ctx, `INSERT INTO clusters
		(id,org_id,name,state,connected_at,last_seen_at) VALUES
		('pending','org:a','pending','pending_registration',NULL,NULL),
		('disconnected','org:a','disconnected','active',$1,$1),
		('live','org:a','live','active',$1,$1),
		('revoked','org:a','revoked','revoked',$1,$2),
		('decommissioned','org:a','decommissioned','decommissioned',$1,$1),
		('at-end','org:a','at-end','active',$1,$3),
		('live-b','org:b','live-b','active',$1,$1)`, observedAt.Add(-time.Hour), observedAt.Add(-48*time.Hour), observedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := store.database.Pool.Exec(ctx, `INSERT INTO agent_sessions
		(cluster_id,session_id,owner_instance,expires_at) VALUES
		('live',gen_random_uuid(),'server-a',$1),('live-b',gen_random_uuid(),'server-b',$1)`, observedAt.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, assertion := range []struct {
		scope, orgID                  string
		registered, connected, recent int64
	}{
		{ScopeOrganization, "org:a", 4, 1, 2},
		{ScopeInstance, "", 5, 2, 3},
	} {
		got, err := store.CurrentClusters(ctx, assertion.scope, assertion.orgID, Window24h, observedAt)
		if err != nil {
			t.Fatal(err)
		}
		if got.Registered != assertion.registered || got.CurrentlyConnected != assertion.connected || got.RecentlyActive != assertion.recent || !got.ObservedAt.Equal(observedAt) {
			t.Errorf("CurrentClusters(%s,%s) = %+v, want %d/%d/%d", assertion.scope, assertion.orgID, got, assertion.registered, assertion.connected, assertion.recent)
		}
	}
}
