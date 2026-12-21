//go:build integration

package tenancy_test

import (
	"context"
	"errors"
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
