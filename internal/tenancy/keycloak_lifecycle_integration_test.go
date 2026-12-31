//go:build integration

package tenancy_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/tenancy"
)

func TestDeleteTeamFailureAfterCommitResumesWithoutDuplicateEvents(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	store := tenancy.NewStore()
	svc := tenancy.NewService(database, idp, store, nil)
	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	team, err := svc.CreateTeam(ctx, "user-1", "acme", "temporary", "viewer")
	if err != nil {
		t.Fatal(err)
	}
	oldGroupID := idp.groupIDs[team.KeycloakGroupPath]
	idp.deleteGroupErr = errors.New("keycloak unavailable")
	if err := svc.DeleteTeam(ctx, "user-1", "acme", "temporary"); err == nil {
		t.Fatal("expected external failure after DB commit")
	}
	if _, err := svc.GetTeamByName(ctx, "acme", "temporary"); !errors.Is(err, tenancy.ErrTeamNotFound) {
		t.Fatalf("deleted projection error = %v", err)
	}
	var pending int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM keycloak_lifecycle_intents WHERE state='pending'`).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 1 {
		t.Fatalf("pending intents = %d, want 1", pending)
	}
	if _, err := svc.CreateTeam(ctx, "user-1", "acme", "temporary", "viewer"); !errors.Is(err, tenancy.ErrTeamDeletionPending) {
		t.Fatalf("same-path recreation error = %v, want pending tombstone", err)
	}
	idp.deleteGroupErr = nil
	if _, err := database.Pool.Exec(ctx, `UPDATE keycloak_lifecycle_intents SET next_attempt_at=now()-interval '1 second'`); err != nil {
		t.Fatal(err)
	}
	processed, err := svc.ReconcileKeycloakIntent(ctx, "test", time.Second)
	if err != nil || !processed {
		t.Fatalf("reconcile = %v, %v", processed, err)
	}
	var completed int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM keycloak_lifecycle_intents WHERE state='completed'`).Scan(&completed); err != nil {
		t.Fatal(err)
	}
	if completed != 1 {
		t.Fatalf("completed intents = %d, want 1", completed)
	}
	var deletedEvents int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action='team.deleted' AND object_id=$1`, team.ID).Scan(&deletedEvents); err != nil {
		t.Fatal(err)
	}
	if deletedEvents != 1 {
		t.Fatalf("team.deleted audit count = %d, want exactly one", deletedEvents)
	}
	deliverTenancyProjectionOutbox(t, database)
	if _, err := svc.CreateTeam(ctx, "user-1", "acme", "temporary", "viewer"); err != nil {
		t.Fatalf("recreate after reconciliation: %v", err)
	}
	newGroupID := idp.groupIDs[team.KeycloakGroupPath]
	if newGroupID == oldGroupID {
		t.Fatal("recreated group did not receive a new generation")
	}
	for _, deleted := range idp.deletedGroupIDs {
		if deleted == newGroupID {
			t.Fatal("stale intent deleted the recreated group generation")
		}
	}
	processed, err = svc.ReconcileKeycloakIntent(ctx, "test", time.Second)
	if err != nil || processed {
		t.Fatalf("second reconcile = %v, %v; want no work", processed, err)
	}
	cutoff, err := store.PruneCompletedIntents(ctx, database.Pool, time.Now().Add(time.Hour), 1)
	if err != nil || cutoff != 1 {
		t.Fatalf("completed intent retention = %d, %v", cutoff, err)
	}
	_ = org
}

type blockedFirstCreateIDP struct {
	*fakeIdP
	armed    atomic.Bool
	calls    atomic.Int32
	resolved chan struct{}
	resume   chan struct{}
}

func (f *blockedFirstCreateIDP) CreateGroup(ctx context.Context, path string) (string, error) {
	id, err := f.fakeIdP.CreateGroup(ctx, path)
	f.calls.Add(1)
	if err == nil && f.armed.CompareAndSwap(true, false) {
		close(f.resolved)
		select {
		case <-f.resume:
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	return id, err
}

type emptyGroupIDP struct{ *fakeIdP }

func (f *emptyGroupIDP) GroupID(context.Context, string) (string, error) { return "", nil }

func TestDeleteTeamRejectsEmptyResolvedGroupID(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := &emptyGroupIDP{fakeIdP: newFakeIdP()}
	svc := tenancy.NewService(database, idp, tenancy.NewStore(), nil)
	if _, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateTeam(ctx, "user-1", "acme", "temporary", "viewer"); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteTeam(ctx, "user-1", "acme", "temporary"); err == nil {
		t.Fatal("empty resolved group ID was accepted")
	}
	if _, err := svc.GetTeamByName(ctx, "acme", "temporary"); err != nil {
		t.Fatalf("team mutated after malformed group ID: %v", err)
	}
	var intents int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM keycloak_lifecycle_intents`).Scan(&intents); err != nil {
		t.Fatal(err)
	}
	if intents != 0 {
		t.Fatalf("malformed resolution created %d intents", intents)
	}
}

func TestCreateTeamRecreatesGroupDeletedDuringCreate(t *testing.T) {
	database := setupDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	idp := &blockedFirstCreateIDP{fakeIdP: newFakeIdP(), resolved: make(chan struct{}), resume: make(chan struct{})}
	svc := tenancy.NewService(database, idp, tenancy.NewStore(), nil)
	if _, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	team, err := svc.CreateTeam(ctx, "user-1", "acme", "temporary", "viewer")
	if err != nil {
		t.Fatal(err)
	}
	oldGroupID, err := idp.GroupID(ctx, team.KeycloakGroupPath)
	if err != nil {
		t.Fatal(err)
	}
	before := idp.calls.Load()
	idp.armed.Store(true)
	created := make(chan error, 1)
	go func() {
		_, err := svc.CreateTeam(ctx, "user-1", "acme", "temporary", "viewer")
		created <- err
	}()
	select {
	case <-idp.resolved:
	case <-ctx.Done():
		t.Fatal("create did not resolve the original group")
	}
	if err := svc.DeleteTeam(ctx, "user-1", "acme", "temporary"); err != nil {
		t.Fatalf("delete during blocked create: %v", err)
	}
	deliverTenancyProjectionOutbox(t, database)
	close(idp.resume)
	if err := <-created; err != nil {
		t.Fatalf("create after completed deletion: %v", err)
	}
	if got := idp.calls.Load() - before; got != 2 {
		t.Fatalf("external creates = %d, want stale-generation retry", got)
	}
	newGroupID, err := idp.GroupID(ctx, team.KeycloakGroupPath)
	if err != nil {
		t.Fatalf("committed team has no external group: %v", err)
	}
	if newGroupID == oldGroupID {
		t.Fatalf("group generation was not recreated: %q", newGroupID)
	}
	if _, err := svc.GetTeamByName(ctx, "acme", "temporary"); err != nil {
		t.Fatalf("committed team projection missing: %v", err)
	}
}
