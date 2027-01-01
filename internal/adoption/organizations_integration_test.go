//go:build integration

package adoption

import (
	"context"
	"reflect"
	"testing"
	"time"
)

func TestOrganizationSnapshotPageMatchesIndividualSnapshots(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	asOf := time.Date(2026, time.January, 15, 12, 5, 0, 0, time.UTC)
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_refresh_state SET coverage_start=$1 WHERE id=1`, asOf.Add(-61*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, fact := range []Fact{
		{Key: "page:user", OrgID: "org:a", ActorSubject: "subject", Kind: FactUserActivity, Feature: FeatureApprovals, OccurredAt: asOf.Add(-time.Hour), Source: "server_activity", SourceReference: "page:user", AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion},
		{Key: "page:deploy", OrgID: "org:a", Kind: FactManagedOperation, Feature: FeatureDeployments, ClusterID: "cluster-a", OccurredAt: asOf.Add(-time.Hour), Source: "outbox", SourceReference: "page:deploy", AttributionSource: "outbox_workflow_ownership", RuleVersion: RuleVersion},
		{Key: "page:login", OrgID: "org:b", ActorSubject: "subject-b", Kind: FactLogin, OccurredAt: asOf.Add(-time.Hour), Source: "server_activity", SourceReference: "page:login", AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion},
	} {
		if _, err := store.RecordFact(ctx, fact); err != nil {
			t.Fatal(err)
		}
	}
	previous := asOf.Add(-24 * time.Hour)
	if err := store.Refresh(ctx, previous); err != nil {
		t.Fatal(err)
	}
	if err := store.Refresh(ctx, asOf); err != nil {
		t.Fatal(err)
	}
	states := []FeatureState{
		{OrgID: "org:a", Feature: FeatureDeployments, Enabled: true, Configured: true},
		{OrgID: "org:a", Feature: FeatureApprovals, Enabled: true, Configured: true},
		{OrgID: "org:a", Feature: FeatureFleetRollouts, Enabled: false},
		{OrgID: "org:b", Feature: FeatureDeployments, Enabled: true},
		{OrgID: "org:b", Feature: FeatureApprovals, Enabled: false},
		{OrgID: "org:b", Feature: FeatureFleetRollouts, Enabled: false},
	}
	for _, at := range []time.Time{previous, asOf} {
		if err := store.PublishFeatureStates(ctx, at, states); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_refresh_state SET last_success_at=$1,source_watermark=$1 WHERE id=1`, asOf); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordCoverageGap(ctx, "page-current-gap", "org:a", asOf.Add(-time.Hour), "activity_recording_failed"); err != nil {
		t.Fatal(err)
	}
	service := NewService(store, nil)
	service.now = func() time.Time { return asOf.Add(time.Minute) }
	first, next, err := service.ListOrganizationSnapshots(ctx, Window24h, "", 1)
	if err != nil || len(first) != 1 || next == "" {
		t.Fatalf("first organization page = %+v next=%q err=%v", first, next, err)
	}
	second, next, err := service.ListOrganizationSnapshots(ctx, Window24h, next, 100)
	if err != nil || len(second) != 1 || next != "" {
		t.Fatalf("second organization page = %+v next=%q err=%v", second, next, err)
	}
	for _, item := range append(first, second...) {
		individual, err := service.Snapshot(ctx, ScopeOrganization, item.Organization.ID, Window24h)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(item.Adoption, individual) {
			t.Errorf("batched snapshot differs for %s:\nbatched=%+v\nindividual=%+v", item.Organization.ID, item.Adoption, individual)
		}
	}
}
