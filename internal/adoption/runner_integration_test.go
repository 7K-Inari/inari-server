//go:build integration

package adoption

import (
	"context"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/planlimits"
)

func TestRunnerPublishesFreshAdoptionWithinFiveMinutes(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	now := time.Now().UTC()
	asOf := BucketStart(now)
	if _, err := store.RecordFact(ctx, Fact{Key: "runner-activity", OrgID: "org:a", ActorSubject: "runner-user", Kind: FactUserActivity,
		OccurredAt: asOf.Add(-time.Minute), Source: "server_activity", SourceReference: "runner-activity", AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion}); err != nil {
		t.Fatal(err)
	}
	limits := planlimits.NewEvaluator(planlimits.UnlimitedProvider{}, "")
	service := NewService(store, limits)
	service.now = func() time.Time { return now }
	runner := NewRunner(store, service, time.Minute, 500)
	runner.now = func() time.Time { return now }
	if err := runner.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	view, err := service.Snapshot(ctx, ScopeOrganization, "org:a", Window24h)
	if err != nil {
		t.Fatal(err)
	}
	if view.Meta.RefreshStatus != "fresh" || view.ActiveUsers.Value == nil || *view.ActiveUsers.Value != 1 {
		t.Fatalf("runner view = %+v, want one fresh active user", view)
	}
	if len(view.Features) != 3 || findFeatureMetric(view.Features, FeatureDeployments).Rate.Denominator != 1 {
		t.Errorf("runner features = %+v, want all three with deployment denominator one", view.Features)
	}
}
