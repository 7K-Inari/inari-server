//go:build integration

package adoption

import (
	"context"
	"testing"
	"time"
)

func TestPublishDailyRangeReconstructsRetainedDays(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	from := time.Date(2026, time.January, 13, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, time.January, 15, 12, 5, 0, 0, time.UTC)
	if _, err := store.RecordFact(ctx, Fact{Key: "historical-day", OrgID: "org:a", ActorSubject: "historical-user", Kind: FactUserActivity,
		OccurredAt: from.Add(10 * time.Hour), Source: "server_activity", SourceReference: "historical-day", AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion}); err != nil {
		t.Fatal(err)
	}
	states := []FeatureState{{OrgID: "org:a", Feature: FeatureDeployments, Enabled: true, Configured: true}}
	if err := store.PublishDailyRange(ctx, from, to, states); err != nil {
		t.Fatal(err)
	}
	var users int64
	if err := store.database.Pool.QueryRow(ctx, `SELECT active_users FROM adoption_org_daily
		WHERE org_id='org:a' AND day=$1 AND rule_version=$2`, from, RuleVersion).Scan(&users); err != nil {
		t.Fatalf("historical daily row was not reconstructed: %v", err)
	}
	if users != 1 {
		t.Errorf("historical daily users = %d, want 1", users)
	}
}
