//go:build integration

package adoption

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/7K-Inari/inari-server/internal/types"
)

func TestActivityRecorderAndLoginReceipts(t *testing.T) {
	store := newAdoptionDatabase(t)
	recorder := NewActivityRecorder(store)
	asOf := time.Date(2026, time.January, 15, 12, 5, 0, 0, time.UTC)
	recorder.now = func() time.Time { return asOf.Add(-time.Minute) }
	ctx := context.Background()
	if err := recorder.RecordMeaningfulRead(ctx, "org:a", "subject-a", types.ActorClassHuman, "listCatalog"); err != nil {
		t.Fatal(err)
	}
	if err := recorder.RecordMeaningfulRead(ctx, "org:a", "user:machine", types.ActorClassMachine, "listCatalog"); err != nil {
		t.Fatalf("machine read was not excluded fail-open: %v", err)
	}
	if err := recorder.RecordMeaningfulRead(ctx, "org:a", "user:unknown", types.ActorClassUnknown, "listCatalog"); err != nil {
		t.Fatalf("unknown read was not quarantined fail-open: %v", err)
	}
	reason, err := store.CoverageGapReason(ctx, ScopeOrganization, "org:a", asOf.Add(-2*time.Minute), asOf)
	if err != nil || reason != "actor_class_unknown" {
		t.Fatalf("unknown read coverage reason=%q err=%v, want actor_class_unknown", reason, err)
	}
	if err := recorder.RecordMeaningfulRead(ctx, "org:a", "subject-a", types.ActorClassHuman, "listClusters"); err == nil {
		t.Error("excluded GET was recorded as meaningful activity")
	}
	firstID, secondID := uuid.New(), uuid.New()
	replayed, err := recorder.RecordLogin(ctx, LoginEvent{OrgID: "org:b", ActorSubject: "subject-b", ActorClass: types.ActorClassHuman, EventID: firstID, ContractVersion: "v1"})
	if err != nil || replayed {
		t.Fatalf("first login replay=%t err=%v, want false/nil", replayed, err)
	}
	replayed, err = recorder.RecordLogin(ctx, LoginEvent{OrgID: "org:b", ActorSubject: "subject-b", ActorClass: types.ActorClassHuman, EventID: firstID, ContractVersion: "v1"})
	if err != nil || !replayed {
		t.Fatalf("duplicate login replay=%t err=%v, want true/nil", replayed, err)
	}
	if _, err := recorder.RecordLogin(ctx, LoginEvent{OrgID: "org:b", ActorSubject: "subject-b", ActorClass: types.ActorClassHuman, EventID: secondID, ContractVersion: "v1"}); err != nil {
		t.Fatal(err)
	}
	replayed, err = recorder.RecordLogin(ctx, LoginEvent{OrgID: "org:b", ActorSubject: "user:machine", ActorClass: types.ActorClassMachine, EventID: uuid.New(), ContractVersion: "v1"})
	if !errors.Is(err, ErrLoginActorExcluded) || replayed {
		t.Fatalf("machine login replay=%t err=%v, want explicit exclusion", replayed, err)
	}
	replayed, err = recorder.RecordLogin(ctx, LoginEvent{OrgID: "org:b", ActorSubject: "user:unknown", ActorClass: types.ActorClassUnknown, EventID: uuid.New(), ContractVersion: "v1"})
	if !errors.Is(err, ErrLoginActorUnavailable) || replayed {
		t.Fatalf("unknown login replay=%t err=%v, want quarantined unavailable result", replayed, err)
	}
	reason, err = store.CoverageGapReason(ctx, ScopeOrganization, "org:b", asOf.Add(-2*time.Minute), asOf)
	if err != nil || reason != "actor_class_unknown" {
		t.Fatalf("unknown login coverage reason=%q err=%v, want actor_class_unknown", reason, err)
	}
	if err := store.Refresh(ctx, asOf); err != nil {
		t.Fatal(err)
	}
	orgA, err := store.Snapshot(ctx, ScopeOrganization, "org:a", Window24h, asOf)
	if err != nil {
		t.Fatal(err)
	}
	if orgA.ActiveUsers != 1 || orgA.Logins != 0 {
		t.Errorf("curated read aggregate = %+v, want one active user and no login", orgA)
	}
	orgB, err := store.Snapshot(ctx, ScopeOrganization, "org:b", Window24h, asOf)
	if err != nil {
		t.Fatal(err)
	}
	if orgB.ActiveUsers != 0 || orgB.Logins != 2 || orgB.ActiveOrganizations != 0 || IsSmallCohort(orgB.ActiveUsers) {
		t.Errorf("login-only aggregate = %+v, want two logins and no active user/org", orgB)
	}
}

func TestAllApprovedReadsActivateUsersWithoutExcludedInflation(t *testing.T) {
	store := newAdoptionDatabase(t)
	recorder := NewActivityRecorder(store)
	asOf := time.Date(2026, time.January, 15, 12, 5, 0, 0, time.UTC)
	recorder.now = func() time.Time { return asOf.Add(-time.Minute) }
	ctx := context.Background()
	operations := []string{"listCatalog", "getCatalogItem", "getSourceCatalogItem", "listTemplates", "getTemplate", "getSourceTemplate"}
	for i, operation := range operations {
		subject := "read-only-" + string(rune('a'+i))
		for attempt := 0; attempt < 2; attempt++ {
			if err := recorder.RecordMeaningfulRead(ctx, "org:a", subject, types.ActorClassHuman, operation); err != nil {
				t.Fatalf("%s read: %v", operation, err)
			}
		}
		if err := recorder.RecordMeaningfulRead(ctx, "org:a", "excluded-machine", types.ActorClassMachine, operation); err != nil {
			t.Fatalf("machine %s exclusion: %v", operation, err)
		}
	}
	for _, operation := range []string{"getOverview", "listAuditEvents", "tokenRefresh", "listClusters"} {
		if err := recorder.RecordMeaningfulRead(ctx, "org:a", "excluded-only", types.ActorClassHuman, operation); err == nil {
			t.Fatalf("unapproved %s operation was accepted", operation)
		}
	}
	if _, err := recorder.RecordLogin(ctx, LoginEvent{OrgID: "org:b", ActorSubject: "login-only", ActorClass: types.ActorClassHuman, EventID: uuid.New(), ContractVersion: "v1"}); err != nil {
		t.Fatal(err)
	}
	if err := store.Refresh(ctx, asOf); err != nil {
		t.Fatal(err)
	}
	orgA, err := store.Snapshot(ctx, ScopeOrganization, "org:a", Window24h, asOf)
	if err != nil {
		t.Fatal(err)
	}
	if orgA.ActiveUsers != 6 || orgA.Logins != 0 {
		t.Errorf("six-operation org aggregate = %+v, want six distinct users and zero logins", orgA)
	}
	orgB, err := store.Snapshot(ctx, ScopeOrganization, "org:b", Window24h, asOf)
	if err != nil {
		t.Fatal(err)
	}
	if orgB.ActiveUsers != 0 || orgB.Logins != 1 || orgB.ActiveOrganizations != 0 {
		t.Errorf("login-only org aggregate = %+v, want zero active users/orgs and one login", orgB)
	}
	instance, err := store.Snapshot(ctx, ScopeInstance, "", Window24h, asOf)
	if err != nil {
		t.Fatal(err)
	}
	if instance.ActiveUsers != 6 || instance.Logins != 1 {
		t.Errorf("instance aggregate = %+v, want six users and one separate login", instance)
	}
	var excludedFacts, tokenReceipts int
	if err := store.database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM adoption_activity_facts WHERE actor_subject IN ('excluded-only','excluded-machine','login-only') AND kind='user_activity'),
		(SELECT count(*) FROM adoption_event_receipts WHERE actor_subject='excluded-only')`).Scan(&excludedFacts, &tokenReceipts); err != nil {
		t.Fatal(err)
	}
	if excludedFacts != 0 || tokenReceipts != 0 {
		t.Errorf("excluded user facts/token receipts = %d/%d, want 0/0", excludedFacts, tokenReceipts)
	}
}

func TestActivityRecorderPersistsFailureGapAfterRequestCancellation(t *testing.T) {
	store := newAdoptionDatabase(t)
	recorder := NewActivityRecorder(store)
	asOf := time.Date(2026, time.January, 15, 12, 5, 0, 0, time.UTC)
	recorder.now = func() time.Time { return asOf.Add(-time.Minute) }
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := recorder.RecordMeaningfulRead(ctx, "org:a", "subject-a", types.ActorClassHuman, "listCatalog")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled activity write error = %v, want context.Canceled", err)
	}
	reason, err := store.CoverageGapReason(context.Background(), ScopeOrganization, "org:a", asOf.Add(-2*time.Minute), asOf)
	if err != nil || reason != "activity_recording_failed" {
		t.Fatalf("failed activity coverage reason=%q err=%v, want activity_recording_failed", reason, err)
	}
}

func TestLoginEventIDIsScopedToOrganizationAndActor(t *testing.T) {
	store := newAdoptionDatabase(t)
	recorder := NewActivityRecorder(store)
	recorder.now = func() time.Time { return time.Date(2026, time.January, 15, 12, 0, 0, 0, time.UTC) }
	ctx := context.Background()
	eventID := uuid.New()
	events := []LoginEvent{
		{OrgID: "org:a", ActorSubject: "actor-a", ActorClass: types.ActorClassHuman, EventID: eventID, ContractVersion: "v1"},
		{OrgID: "org:b", ActorSubject: "actor-a", ActorClass: types.ActorClassHuman, EventID: eventID, ContractVersion: "v1"},
		{OrgID: "org:a", ActorSubject: "actor-b", ActorClass: types.ActorClassHuman, EventID: eventID, ContractVersion: "v1"},
	}
	for _, event := range events {
		replayed, err := recorder.RecordLogin(ctx, event)
		if err != nil || replayed {
			t.Fatalf("cross-owner login %+v replay=%t err=%v", event, replayed, err)
		}
	}
	for _, event := range events {
		replayed, err := recorder.RecordLogin(ctx, event)
		if err != nil || !replayed {
			t.Fatalf("owner-scoped replay %+v replay=%t err=%v", event, replayed, err)
		}
	}
	var facts, receipts int
	if err := store.database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM adoption_activity_facts WHERE kind='login'),
		(SELECT count(*) FROM adoption_event_receipts)`).Scan(&facts, &receipts); err != nil {
		t.Fatal(err)
	}
	if facts != 3 || receipts != 3 {
		t.Fatalf("cross-owner login facts/receipts = %d/%d, want 3/3", facts, receipts)
	}
}

func TestLoginReplaySurvivesNonAlignedRetentionBoundary(t *testing.T) {
	store := newAdoptionDatabase(t)
	recorder := NewActivityRecorder(store)
	receivedAt := time.Date(2026, time.January, 15, 12, 2, 0, 0, time.UTC)
	recorder.now = func() time.Time { return receivedAt }
	ctx := context.Background()
	event := LoginEvent{OrgID: "org:a", ActorSubject: "actor-a", ActorClass: types.ActorClassHuman, EventID: uuid.New(), ContractVersion: "v1"}
	if replayed, err := recorder.RecordLogin(ctx, event); err != nil || replayed {
		t.Fatalf("initial login replay=%t err=%v", replayed, err)
	}
	if _, err := store.PruneRetention(ctx, receivedAt.Add(35*24*time.Hour+time.Second), 500); err != nil {
		t.Fatal(err)
	}
	if replayed, err := recorder.RecordLogin(ctx, event); err != nil || !replayed {
		t.Fatalf("post-retention replay=%t err=%v, want durable idempotent replay", replayed, err)
	}
}

func TestConcurrentLoginRateLimitSerializesPerActorAndOrg(t *testing.T) {
	store := newAdoptionDatabase(t)
	recorder := NewActivityRecorder(store)
	now := time.Date(2026, time.January, 15, 12, 5, 0, 0, time.UTC)
	recorder.now = func() time.Time { return now }
	ctx := context.Background()
	const attempts = 40
	type result struct {
		event    LoginEvent
		replayed bool
		err      error
	}
	start := make(chan struct{})
	results := make(chan result, attempts)
	var wg sync.WaitGroup
	for i := 0; i < attempts; i++ {
		event := LoginEvent{OrgID: "org:a", ActorSubject: "subject-a", ActorClass: types.ActorClassHuman, EventID: uuid.New(), ContractVersion: "v1"}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			replayed, err := recorder.RecordLogin(ctx, event)
			results <- result{event: event, replayed: replayed, err: err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	accepted := make([]LoginEvent, 0, 30)
	limited := 0
	for result := range results {
		switch {
		case result.err == nil && !result.replayed:
			accepted = append(accepted, result.event)
		case errors.Is(result.err, ErrLoginRateLimited):
			limited++
		default:
			t.Errorf("concurrent login replay=%t err=%v, want one new receipt or rate limit", result.replayed, result.err)
		}
	}
	if len(accepted) != 30 || limited != attempts-30 {
		t.Fatalf("concurrent logins accepted=%d limited=%d, want 30 and %d", len(accepted), limited, attempts-30)
	}
	if len(accepted) > 0 {
		replayed, err := recorder.RecordLogin(ctx, accepted[0])
		if err != nil || !replayed {
			t.Fatalf("accepted event replay after rate limit replay=%t err=%v, want true/nil", replayed, err)
		}
	}
	var receipts int
	if err := store.database.Pool.QueryRow(ctx, `SELECT count(*) FROM adoption_event_receipts WHERE org_id='org:a' AND actor_subject='subject-a'`).Scan(&receipts); err != nil {
		t.Fatal(err)
	}
	if receipts != 30 {
		t.Fatalf("persisted receipts = %d, want 30", receipts)
	}
}
