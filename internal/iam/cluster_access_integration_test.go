//go:build integration

package iam

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/jackc/pgx/v5"
)

func clusterAccessCounts(t *testing.T, database *db.DB, orgID string) (grants, audits, outbox int) {
	t.Helper()
	if err := database.Pool.QueryRow(context.Background(), `SELECT
		(SELECT count(*) FROM cluster_access_grants WHERE org_id=$1),
		(SELECT count(*) FROM audit_events WHERE org_id=$1),
		(SELECT count(*) FROM outbox WHERE org_id=$1)`, orgID).Scan(&grants, &audits, &outbox); err != nil {
		t.Fatal(err)
	}
	return grants, audits, outbox
}

func TestClusterAccessApplicationRegistrationProposalsAreAtomic(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	application, err := NewClusterAccessApplication(fixture.database, audit.NewStore())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	orgID := fixture.orgs[0]
	rollback := errors.New("force cluster registration rollback")
	if err := fixture.database.WithTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO clusters(id,org_id,name) VALUES ('cluster-new',$1,'new')`, orgID); err != nil {
			return err
		}
		if err := application.ProposeClusterRegistrationDefaults(ctx, tx, orgID, "cluster-new", "creator"); err != nil {
			return fmt.Errorf("ProposeClusterRegistrationDefaults: %w", err)
		}
		return rollback
	}); !errors.Is(err, rollback) {
		t.Fatalf("rollback error = %v, want %v", err, rollback)
	}
	grants, audits, outbox := clusterAccessCounts(t, fixture.database, orgID)
	if grants != 0 || audits != 0 || outbox != 0 {
		t.Fatalf("rollback left grants/audits/outbox = %d/%d/%d", grants, audits, outbox)
	}
	var clusters int
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT count(*) FROM clusters WHERE org_id=$1 AND id='cluster-new'`, orgID).Scan(&clusters); err != nil {
		t.Fatal(err)
	}
	if clusters != 0 {
		t.Fatal("rolled-back cluster remained")
	}

	if err := fixture.database.WithTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO clusters(id,org_id,name) VALUES ('cluster-new',$1,'new')`, orgID); err != nil {
			return err
		}
		return application.ProposeClusterRegistrationDefaults(ctx, tx, orgID, "cluster-new", "creator")
	}); err != nil {
		t.Fatalf("clean retry: %v", err)
	}
	grants, audits, outbox = clusterAccessCounts(t, fixture.database, orgID)
	if grants != 4 || audits != 4 || outbox != 4 {
		t.Errorf("committed grants/audits/outbox = %d/%d/%d, want 4/4/4", grants, audits, outbox)
	}
	var states int
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT count(*) FROM cluster_access_grants WHERE org_id=$1 AND cluster_id='cluster-new' AND state='proposed' AND confirmed_by IS NULL`, orgID).Scan(&states); err != nil {
		t.Fatal(err)
	}
	if states != 4 {
		t.Errorf("proposed unconfirmed grants = %d, want 4", states)
	}
	listed, err := application.ListClusterAccessGrants(ctx, orgID, "cluster-new")
	if err != nil || len(listed) != 4 {
		t.Errorf("ListClusterAccessGrants = %+v, %v", listed, err)
	}
	listed, err = application.ListClusterAccessGrants(ctx, fixture.orgs[1], "cluster-new")
	if err != nil || len(listed) != 0 {
		t.Errorf("cross-org grant list = %+v, %v", listed, err)
	}

	beforeGrants, beforeAudits, beforeOutbox := grants, audits, outbox
	var inactiveErr error
	if err := fixture.database.WithTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO clusters(id,org_id,name) VALUES ('cluster-retired',$1,'retired')`, orgID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE teams SET deleted_at=now() WHERE org_id=$1 AND name='viewers'`, orgID); err != nil {
			return err
		}
		inactiveErr = application.ProposeClusterRegistrationDefaults(ctx, tx, orgID, "cluster-retired", "creator")
		return errors.New("rollback inactive team")
	}); err == nil {
		t.Fatal("inactive-team registration unexpectedly committed")
	}
	if !errors.Is(inactiveErr, ErrInactiveSubject) {
		t.Fatalf("retired-team proposal error = %v, want inactive subject", inactiveErr)
	}
	grants, audits, outbox = clusterAccessCounts(t, fixture.database, orgID)
	if grants != beforeGrants || audits != beforeAudits || outbox != beforeOutbox {
		t.Errorf("inactive-team rollback changed counts to %d/%d/%d, want %d/%d/%d", grants, audits, outbox, beforeGrants, beforeAudits, beforeOutbox)
	}
}

func TestClusterAccessApplicationProposeGrantIsEventEmittingAndIdempotent(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	application, err := NewClusterAccessApplication(fixture.database, audit.NewStore())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	orgID := fixture.orgs[0]
	beforeGrants, beforeAudits, beforeOutbox := clusterAccessCounts(t, fixture.database, orgID)
	first, err := application.ProposeClusterAccessGrant(ctx, orgID, "cluster-a", "developers", ClusterAccessEditor, "scaffold-actor")
	if err != nil {
		t.Fatal(err)
	}
	if first.State != GrantProposed || first.TeamID == "" || first.ConfirmedBy != "" {
		t.Fatalf("proposed grant = %+v", first)
	}
	second, err := application.ProposeClusterAccessGrant(ctx, orgID, "cluster-a", "developers", ClusterAccessEditor, "scaffold-actor")
	if err != nil {
		t.Fatal(err)
	}
	if second.ID != first.ID || second.Revision != first.Revision {
		t.Fatalf("idempotent retry = %+v, want unchanged %+v", second, first)
	}
	grants, audits, outbox := clusterAccessCounts(t, fixture.database, orgID)
	if grants != beforeGrants+1 || audits != beforeAudits+1 || outbox != beforeOutbox+1 {
		t.Fatalf("grant/audit/outbox counts = %d/%d/%d, want one mutation", grants, audits, outbox)
	}
	if _, err := application.ProposeClusterAccessGrant(ctx, orgID, "cluster-a", "developers", ClusterAccessAdmin, "scaffold-actor"); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting active grant error = %v, want ErrConflict", err)
	}
	grants, audits, outbox = clusterAccessCounts(t, fixture.database, orgID)
	if grants != beforeGrants+1 || audits != beforeAudits+1 || outbox != beforeOutbox+1 {
		t.Fatalf("conflict changed grant/audit/outbox counts = %d/%d/%d", grants, audits, outbox)
	}
}

func TestClusterAccessApplicationLifecycleEventsPreserveStoreNoEventContract(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	application, err := NewClusterAccessApplication(fixture.database, audit.NewStore())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	orgID := fixture.orgs[0]
	grant, err := fixture.store.CreateClusterAccessGrant(ctx, orgID, "cluster-a", "developers", ClusterAccessEditor, "alice")
	if err != nil {
		t.Fatal(err)
	}
	grant, err = application.AdjustClusterAccessGrant(ctx, orgID, grant.ID, ClusterAccessViewer, 1, "alice")
	if err != nil || grant.Revision != 2 {
		t.Fatalf("application adjust = %+v, %v", grant, err)
	}
	grant, err = application.ConfirmClusterAccessGrant(ctx, orgID, grant.ID, 2, "security-admin")
	if err != nil || grant.State != GrantConfirmed || grant.Revision != 3 {
		t.Fatalf("application confirm = %+v, %v", grant, err)
	}
	grant, err = application.DeactivateClusterAccessGrant(ctx, orgID, grant.ID, 3, "security-admin")
	if err != nil || grant.State != GrantDeactivated || grant.Revision != 4 {
		t.Fatalf("application deactivate = %+v, %v", grant, err)
	}
	grants, audits, outbox := clusterAccessCounts(t, fixture.database, orgID)
	if grants != 1 || audits != 3 || outbox != 3 {
		t.Errorf("application grants/audits/outbox = %d/%d/%d, want 1/3/3", grants, audits, outbox)
	}
	var eventCount int
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE org_id=$1 AND event_type=$2`, orgID, EventClusterAccessGrantsChanged).Scan(&eventCount); err != nil {
		t.Fatal(err)
	}
	if eventCount != 3 {
		t.Errorf("grant event count = %d, want 3", eventCount)
	}
	if _, err := application.ConfirmClusterAccessGrant(ctx, fixture.orgs[1], grant.ID, 3, "other-admin"); !errors.Is(err, ErrNotFound) {
		t.Errorf("cross-org confirmation error = %v, want not found", err)
	}

	legacy, err := fixture.store.CreateClusterAccessGrant(ctx, orgID, "cluster-a", "viewers", ClusterAccessViewer, "legacy")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = fixture.store.AdjustClusterAccessGrant(ctx, orgID, legacy.ID, ClusterAccessEditor, 1, "legacy"); err != nil {
		t.Fatal(err)
	}
	if _, err = fixture.store.ConfirmClusterAccessGrant(ctx, orgID, legacy.ID, 2, "legacy"); err != nil {
		t.Fatal(err)
	}
	if _, err = fixture.store.DeactivateClusterAccessGrant(ctx, orgID, legacy.ID, 3); err != nil {
		t.Fatal(err)
	}
	_, auditsAfter, outboxAfter := clusterAccessCounts(t, fixture.database, orgID)
	if auditsAfter != audits || outboxAfter != outbox {
		t.Errorf("legacy Store emitted events: audits/outbox %d/%d, want %d/%d", auditsAfter, outboxAfter, audits, outbox)
	}
}

func TestClusterAccessApplicationConcurrentConfirmDeactivateHasOneWinner(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	application, err := NewClusterAccessApplication(fixture.database, audit.NewStore())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	orgID := fixture.orgs[0]
	grant, err := fixture.store.CreateClusterAccessGrant(ctx, orgID, "cluster-a", "developers", ClusterAccessEditor, "alice")
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		_, err := application.ConfirmClusterAccessGrant(ctx, orgID, grant.ID, 1, "confirmer")
		errs <- err
	}()
	go func() {
		defer wg.Done()
		<-start
		_, err := application.DeactivateClusterAccessGrant(ctx, orgID, grant.ID, 1, "deactivator")
		errs <- err
	}()
	close(start)
	wg.Wait()
	close(errs)
	var successes, stale int
	for err := range errs {
		if err == nil {
			successes++
		} else if errors.Is(err, ErrStaleRevision) {
			stale++
		} else {
			t.Fatalf("unexpected race error: %v", err)
		}
	}
	if successes != 1 || stale != 1 {
		t.Fatalf("race successes/stale = %d/%d", successes, stale)
	}
	grants, audits, outbox := clusterAccessCounts(t, fixture.database, orgID)
	if grants != 1 || audits != 1 || outbox != 1 {
		t.Errorf("race grants/audits/outbox = %d/%d/%d, want exactly one mutation", grants, audits, outbox)
	}
	var revision int64
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT revision FROM cluster_access_grants WHERE org_id=$1 AND id=$2`, orgID, grant.ID).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	if revision != 2 {
		t.Errorf("revision = %d, want 2", revision)
	}
}
