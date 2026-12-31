//go:build integration

package adoption

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPublishRefreshRejectsGenerationGap(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	asOf := BucketStart(time.Now().UTC())
	base := Fact{Key: "generation-base", OrgID: "org:a", ActorSubject: "base", Kind: FactUserActivity,
		OccurredAt: asOf.Add(-2 * time.Hour), Source: "server_activity", SourceReference: "base", AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion}
	if _, err := store.RecordFact(ctx, base); err != nil {
		t.Fatal(err)
	}
	generation, err := store.RefreshWithGeneration(ctx, asOf)
	if err != nil {
		t.Fatal(err)
	}
	late := base
	late.Key, late.SourceReference, late.ActorSubject = "generation-late", "late", "late"
	if _, err := store.RecordFact(ctx, late); err != nil {
		t.Fatal(err)
	}
	if err := store.PublishRefreshSuccess(ctx, asOf, generation); !errors.Is(err, ErrRefreshGenerationChanged) {
		t.Fatalf("publication error = %v, want ErrRefreshGenerationChanged", err)
	}
	state, err := store.RefreshState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if state.SourceWatermark != nil || !state.RepairPending {
		t.Errorf("generation-gap publication state = %+v, want unpublished repair pending", state)
	}
}
