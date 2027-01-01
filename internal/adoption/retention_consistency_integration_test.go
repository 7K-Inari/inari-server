//go:build integration

package adoption

import (
	"context"
	"testing"
	"time"
)

func TestRetentionKeepsPartialBucketWithoutDeletingCurrentCheckpoints(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	now := time.Date(2026, time.January, 15, 12, 5, 30, 0, time.UTC)
	cutoff := now.Add(-35 * 24 * time.Hour)
	retainedAt := cutoff.Add(15 * time.Second)
	for _, fact := range []Fact{
		{Key: "expired-partial", OrgID: "org:a", ActorSubject: "old", Kind: FactUserActivity, OccurredAt: cutoff.Add(-31 * time.Second), Source: "server_activity", SourceReference: "old", AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion},
		{Key: "retained-partial", OrgID: "org:a", ActorSubject: "new", Kind: FactUserActivity, OccurredAt: retainedAt, Source: "server_activity", SourceReference: "new", AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion},
	} {
		if _, err := store.RecordFact(ctx, fact); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Refresh(ctx, BucketStart(now).Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PruneRetention(ctx, now, 500); err != nil {
		t.Fatal(err)
	}
	var retainedFacts, retainedBuckets, members int
	if err := store.database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM adoption_activity_facts WHERE fact_key='retained-partial'),
		(SELECT count(*) FROM adoption_activity_buckets WHERE bucket_start=$1),
		(SELECT count(*) FROM adoption_window_members)`, BucketStart(retainedAt)).Scan(&retainedFacts, &retainedBuckets, &members); err != nil {
		t.Fatal(err)
	}
	if retainedFacts != 1 || retainedBuckets != 1 {
		t.Errorf("retained partial fact/bucket = %d/%d, want 1/1", retainedFacts, retainedBuckets)
	}
	if members != 0 {
		t.Errorf("membership rows for detail outside all rolling windows = %d, want 0", members)
	}
}
