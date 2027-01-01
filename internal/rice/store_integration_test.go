//go:build integration

package rice

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/adoption"
	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/google/uuid"
)

type fakeReachEvaluator struct {
	value int64
	err   error
	asOf  time.Time
}

func (f *fakeReachEvaluator) EvaluateReach(ctx context.Context, ownerScope, orgID, population string, window adoption.Window) (ReachEvaluation, error) {
	if f.err != nil {
		return ReachEvaluation{}, f.err
	}
	duration, _ := window.Duration()
	return ReachEvaluation{Value: f.value, WindowStart: f.asOf.Add(-duration), WindowEnd: f.asOf,
		SourceQueryVersion: "reach." + ownerScope + "." + population + ".v1", AggregateAsOf: f.asOf, RuleVersion: adoption.RuleVersion}, nil
}

func newRiceStore(t *testing.T) (*Store, *fakeReachEvaluator) {
	t.Helper()
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations (id,slug,display_name,keycloak_org_id) VALUES ('org:a','a','A','kc-a')`); err != nil {
		t.Fatal(err)
	}
	evaluator := &fakeReachEvaluator{value: 100, asOf: time.Date(2026, time.January, 15, 12, 5, 0, 0, time.UTC)}
	store := NewStore(database, audit.NewStore()).WithReachEvaluator(evaluator)
	store.now = func() time.Time { return evaluator.asOf.Add(time.Minute) }
	return store, evaluator
}

func TestRiceLifecycleHistoryAndOptimisticConcurrency(t *testing.T) {
	store, evaluator := newRiceStore(t)
	ctx := context.Background()
	proposal, err := store.Create(ctx, CreateInput{OwnerScope: "organization", OrgID: "org:a", Title: "Reduce setup time",
		Description: "Draft", Population: "active_users", Window: adoption.Window24h, Actor: "engineer"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if proposal.CurrentRevision != 1 || proposal.Head.Reach == nil || proposal.Head.Reach.Value != 100 || proposal.Head.Score != nil {
		t.Fatalf("created proposal = %+v", proposal)
	}
	assertAuditCount(t, store, proposal.ID, 1)

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, title := range []string{"First", "Second"} {
		wg.Add(1)
		go func(title string) {
			defer wg.Done()
			_, err := store.UpdateDraft(ctx, "organization", "org:a", proposal.ID, 1, title, "updated", "engineer")
			errs <- err
		}(title)
	}
	wg.Wait()
	close(errs)
	var successes, conflicts int
	for err := range errs {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrRevisionConflict):
			conflicts++
		default:
			t.Fatalf("unexpected concurrent update error: %v", err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("concurrent update successes=%d conflicts=%d, want 1/1", successes, conflicts)
	}
	proposal, err = store.Get(ctx, "organization", "org:a", proposal.ID)
	if err != nil {
		t.Fatal(err)
	}
	if proposal.CurrentRevision != 2 {
		t.Fatalf("current revision = %d, want 2", proposal.CurrentRevision)
	}
	assertAuditCount(t, store, proposal.ID, 2)

	proposal, err = store.UpdateScores(ctx, "organization", "org:a", proposal.ID, 2, 2, 80, 4, "manager")
	if err != nil {
		t.Fatal(err)
	}
	if proposal.Head.Score == nil || *proposal.Head.Score != 40 {
		t.Fatalf("score = %v, want 40", proposal.Head.Score)
	}
	evaluator.value = 200
	proposal, err = store.RefreshReach(ctx, "organization", "org:a", proposal.ID, 3, "active_users", adoption.Window24h, "engineer")
	if err != nil {
		t.Fatal(err)
	}
	if proposal.Head.Reach.Value != 200 || proposal.Head.Score == nil || *proposal.Head.Score != 80 {
		t.Fatalf("refreshed proposal = %+v, want Reach=200 score=80", proposal.Head)
	}
	proposal, err = store.Finalize(ctx, "organization", "org:a", proposal.ID, 4, "manager")
	if err != nil {
		t.Fatal(err)
	}
	if proposal.Status != "finalized" || proposal.CurrentRevision != 5 {
		t.Fatalf("finalized proposal = %+v", proposal)
	}
	if _, err := store.UpdateDraft(ctx, "organization", "org:a", proposal.ID, 5, "forbidden", "", "engineer"); !errors.Is(err, ErrFinalized) {
		t.Fatalf("finalized update error = %v, want ErrFinalized", err)
	}
	history, next, err := store.RevisionsPage(ctx, "organization", "org:a", proposal.ID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if next != "" {
		t.Fatalf("unexpected revision page cursor %q", next)
	}
	if len(history) != 5 || history[0].Revision != 1 || history[4].Revision != 5 || history[4].Reach == nil || history[4].Reach.Value != 200 {
		t.Fatalf("history = %+v, want five complete immutable revisions", history)
	}
	page, next, err := store.RevisionsPage(ctx, "organization", "org:a", proposal.ID, 1, 2)
	if err != nil || len(page) != 2 || page[0].Revision != 2 || page[1].Revision != 3 || next != "3" {
		t.Fatalf("bounded revision page = %+v next=%q err=%v", page, next, err)
	}
	ownerScope, ownerOrg, err := store.ProposalOwner(ctx, proposal.ID)
	if err != nil || ownerScope != "organization" || ownerOrg != "org:a" {
		t.Fatalf("platform owner lookup = %s/%s, err=%v", ownerScope, ownerOrg, err)
	}
	listed, listNext, err := store.ListPage(ctx, "organization", "org:a", "finalized", "", 100)
	if err != nil || len(listed) != 1 || listed[0].ID != proposal.ID || listed[0].Head.Revision != 5 || listNext != "" {
		t.Fatalf("set-based proposal page = %+v next=%q err=%v", listed, listNext, err)
	}
	assertAuditCount(t, store, proposal.ID, 5)

	evaluator.err = ErrReachUnavailable
	if _, err := store.Create(ctx, CreateInput{OwnerScope: "organization", OrgID: "org:a", Title: "No stale reach",
		Population: "active_users", Window: adoption.Window24h, Actor: "engineer"}); !errors.Is(err, ErrReachUnavailable) {
		t.Fatalf("unavailable Reach create error = %v", err)
	}
	assertAuditCount(t, store, proposal.ID, 5)
}

func assertAuditCount(t *testing.T, store *Store, id uuid.UUID, want int) {
	t.Helper()
	var count int
	if err := store.database.Pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_events
		WHERE object_type='rice_proposal' AND object_id=$1`, id.String()).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != want {
		t.Fatalf("RICE audit count = %d, want %d", count, want)
	}
}
