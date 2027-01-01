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

func TestPublishRefreshAllowsExactBoundaryAndScopesLateRepair(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	asOf := BucketStart(time.Now().UTC())
	base := Fact{Key: "boundary-base", OrgID: "org:a", ActorSubject: "base", Kind: FactUserActivity,
		OccurredAt: asOf.Add(-2 * time.Hour), Source: "server_activity", SourceReference: "base", AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion}
	if _, err := store.RecordFact(ctx, base); err != nil {
		t.Fatal(err)
	}
	generation, err := store.RefreshWithGeneration(ctx, asOf)
	if err != nil {
		t.Fatal(err)
	}
	onTime := base
	onTime.Key, onTime.SourceReference, onTime.ActorSubject, onTime.OccurredAt = "boundary-open", "open", "open", asOf
	if _, err := store.RecordFact(ctx, onTime); err != nil {
		t.Fatal(err)
	}
	if err := store.PublishRefreshSuccess(ctx, asOf, generation); err != nil {
		t.Fatalf("open-bucket fact blocked publication: %v", err)
	}
	state, err := store.RefreshState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if state.RepairPending || state.SourceWatermark == nil || !state.SourceWatermark.Equal(asOf) {
		t.Fatalf("on-time publication state = %+v", state)
	}
	late := base
	late.Key, late.SourceReference, late.ActorSubject, late.OccurredAt = "boundary-prior", "prior", "prior", asOf.Add(-5*time.Minute)
	if _, err := store.RecordFact(ctx, late); err != nil {
		t.Fatal(err)
	}
	pending, err := store.RepairPendingFor(ctx, ScopeOrganization, "org:a", Window24h)
	if err != nil || !pending {
		t.Fatalf("affected organization repair = %t, err=%v", pending, err)
	}
	pending, err = store.RepairPendingFor(ctx, ScopeOrganization, "org:b", Window24h)
	if err != nil || pending {
		t.Fatalf("unrelated organization repair = %t, err=%v", pending, err)
	}
	pending, err = store.RepairPendingFor(ctx, ScopeInstance, "", Window24h)
	if err != nil || !pending {
		t.Fatalf("instance repair = %t, err=%v", pending, err)
	}
}
