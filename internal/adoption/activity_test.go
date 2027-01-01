package adoption

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/types"
)

type recordedCoverageGap struct {
	key        string
	orgID      string
	occurredAt time.Time
	reason     string
}

type fakeActivityStore struct {
	facts   []Fact
	gaps    []recordedCoverageGap
	factErr error
	gapErr  error
}

func (s *fakeActivityStore) RecordFact(ctx context.Context, fact Fact) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	s.facts = append(s.facts, fact)
	return true, s.factErr
}

func (s *fakeActivityStore) RecordCoverageGap(ctx context.Context, key, orgID string, occurredAt time.Time, reason string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.gaps = append(s.gaps, recordedCoverageGap{key: key, orgID: orgID, occurredAt: occurredAt, reason: reason})
	return s.gapErr
}

func TestMeaningfulReadRequiresExplicitHumanProvenance(t *testing.T) {
	now := time.Date(2026, time.January, 15, 12, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name          string
		subject       string
		actorClass    types.ActorClass
		wantFact      bool
		wantGapReason string
	}{
		{name: "human without user prefix", subject: "subject-a", actorClass: types.ActorClassHuman, wantFact: true},
		{name: "human with automation-looking subject", subject: "machine:automation", actorClass: types.ActorClassHuman, wantFact: true},
		{name: "machine with human-looking subject", subject: "user:human", actorClass: types.ActorClassMachine},
		{name: "unknown", subject: "user:human", actorClass: types.ActorClassUnknown, wantGapReason: "actor_class_unknown"},
		{name: "missing class", subject: "subject-a", wantGapReason: "actor_class_unknown"},
		{name: "human without subject", actorClass: types.ActorClassHuman, wantGapReason: "actor_class_unknown"},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &fakeActivityStore{}
			recorder := &ActivityRecorder{store: store, now: func() time.Time { return now }}
			err := recorder.RecordMeaningfulRead(context.Background(), "org:a", test.subject, test.actorClass, "listCatalog")
			if err != nil {
				t.Fatal(err)
			}
			if len(store.facts) != 0 && !test.wantFact {
				t.Fatalf("recorded facts = %+v, want explicit exclusion or quarantine", store.facts)
			}
			if test.wantFact {
				if len(store.facts) != 1 || store.facts[0].ActorSubject != test.subject || store.facts[0].OrgID != "org:a" {
					t.Fatalf("recorded facts = %+v, want one explicitly attributed human fact", store.facts)
				}
				if !store.facts[0].OccurredAt.Equal(now) || store.facts[0].SourceReference == "" {
					t.Errorf("fact provenance = %+v, want server time and source reference", store.facts[0])
				}
			}
			if test.wantGapReason == "" {
				if len(store.gaps) != 0 {
					t.Fatalf("coverage gaps = %+v, want none", store.gaps)
				}
				return
			}
			if len(store.gaps) != 1 || store.gaps[0].reason != test.wantGapReason || store.gaps[0].orgID != "org:a" || !store.gaps[0].occurredAt.Equal(now) {
				t.Fatalf("coverage gaps = %+v, want one %s gap", store.gaps, test.wantGapReason)
			}
		})
	}
}

func TestMeaningfulReadFailureRecordsCoverageGapDespiteCancellation(t *testing.T) {
	store := &fakeActivityStore{}
	now := time.Date(2026, time.January, 15, 12, 0, 0, 0, time.UTC)
	recorder := &ActivityRecorder{store: store, now: func() time.Time { return now }}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := recorder.RecordMeaningfulRead(ctx, "org:a", "subject-a", types.ActorClassHuman, "getTemplate")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("RecordMeaningfulRead error = %v, want context cancellation", err)
	}
	if len(store.gaps) != 1 || store.gaps[0].reason != "activity_recording_failed" || !store.gaps[0].occurredAt.Equal(now) {
		t.Fatalf("coverage gaps = %+v, want one detached activity_recording_failed gap", store.gaps)
	}
}

func TestMeaningfulReadReturnsFactAndCoverageGapFailures(t *testing.T) {
	factErr := errors.New("fact write failed")
	gapErr := errors.New("gap write failed")
	store := &fakeActivityStore{factErr: factErr, gapErr: gapErr}
	recorder := &ActivityRecorder{store: store, now: time.Now}
	err := recorder.RecordMeaningfulRead(context.Background(), "org:a", "subject-a", types.ActorClassHuman, "listTemplates")
	if !errors.Is(err, factErr) || !errors.Is(err, gapErr) {
		t.Fatalf("RecordMeaningfulRead error = %v, want both fact and gap failures", err)
	}
	if len(store.gaps) != 1 || store.gaps[0].reason != "activity_recording_failed" {
		t.Fatalf("coverage gaps = %+v, want activity_recording_failed", store.gaps)
	}
}

func TestMeaningfulReadRejectsUnapprovedOperationBeforeAttribution(t *testing.T) {
	store := &fakeActivityStore{}
	recorder := &ActivityRecorder{store: store, now: time.Now}
	if err := recorder.RecordMeaningfulRead(context.Background(), "org:a", "subject-a", types.ActorClassUnknown, "listClusters"); err == nil {
		t.Fatal("unapproved operation succeeded")
	}
	if len(store.facts) != 0 || len(store.gaps) != 0 {
		t.Fatalf("unapproved operation recorded facts=%+v gaps=%+v", store.facts, store.gaps)
	}
}
