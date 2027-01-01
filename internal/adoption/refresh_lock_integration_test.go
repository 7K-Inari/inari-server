//go:build integration

package adoption

import (
	"context"
	"testing"
	"time"
)

func TestRefreshDoesNotBlockOrSkipInFlightFactWriter(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	asOf := BucketStart(time.Now().UTC())
	writer, err := store.database.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback(ctx) }()
	fact := Fact{Key: "concurrent-writer", OrgID: "org:a", ActorSubject: "subject", Kind: FactUserActivity,
		OccurredAt: asOf.Add(-time.Hour), Source: "server_activity", SourceReference: "blocked", AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion}
	if _, err := recordFactTx(ctx, writer, fact); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- store.Refresh(context.Background(), asOf) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("refresh blocked behind an in-flight fact writer")
	}
	if err := writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// Retrying the same asOf is safe: the committed generation is applied once
	// through bucket presence rather than skipped behind the old checkpoint.
	if err := store.Refresh(ctx, asOf); err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.Snapshot(ctx, ScopeOrganization, "org:a", Window24h, asOf)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.ActiveUsers != 1 {
		t.Fatalf("active users after writer commit/retry = %d, want 1", snapshot.ActiveUsers)
	}
	if err := store.Refresh(ctx, asOf); err != nil {
		t.Fatal(err)
	}
	snapshot, err = store.Snapshot(ctx, ScopeOrganization, "org:a", Window24h, asOf)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.ActiveUsers != 1 {
		t.Fatalf("idempotent retry changed active users to %d", snapshot.ActiveUsers)
	}
}
