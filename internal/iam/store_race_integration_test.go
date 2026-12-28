//go:build integration

package iam

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLoadOrganizationSnapshotRepeatableReadAgainstConcurrentWriter(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	orgID := fixture.orgs[0]
	writerCalled := false
	snapshot, err := fixture.store.loadOrganizationSnapshot(context.Background(), orgID, func() {
		writerCalled = true
		if _, err := fixture.store.ApplyBundle(context.Background(), customBundle(orgID), ApplyOptions{ExpectedRevision: 0, Resolver: &fakeResolver{}}); err != nil {
			t.Errorf("concurrent writer: %v", err)
		}
	})
	if err != nil {
		t.Fatalf("LoadOrganizationSnapshot: %v", err)
	}
	if !writerCalled || snapshot.Revision != 0 || len(snapshot.Policies) != 0 || len(snapshot.Roles) != 0 {
		t.Fatalf("mixed snapshot = revision %d, %d Policies, %d Roles", snapshot.Revision, len(snapshot.Policies), len(snapshot.Roles))
	}
	next, err := fixture.store.LoadOrganizationSnapshot(context.Background(), orgID)
	if err != nil {
		t.Fatal(err)
	}
	if next.Revision != 1 || len(next.Policies) != 1 || len(next.Roles) != 1 || len(next.RoleBindings) != 1 || len(next.ResourcePolicies) != 1 {
		t.Fatalf("next snapshot = %+v", next)
	}
}

func TestConcurrentApplySameRevisionHasOneWinner(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	orgID := fixture.orgs[0]
	start := make(chan struct{})
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for _, name := range []string{"race-policy-a", "race-policy-b"} {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			<-start
			policy := customBundle(orgID).Policies[0]
			policy.Name = name
			_, err := fixture.store.ApplyBundle(context.Background(), Bundle{Policies: []Policy{policy}}, ApplyOptions{ExpectedRevision: 0, Resolver: &fakeResolver{}})
			errs <- err
		}(name)
	}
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
		t.Fatalf("race outcomes = %d success, %d stale", successes, stale)
	}
	fixture.requireRevision(t, orgID, 1)
	var policies, versions int
	if err := fixture.database.Pool.QueryRow(context.Background(), `SELECT count(*),(SELECT count(*) FROM iam_policy_versions WHERE org_id=$1) FROM iam_policies WHERE org_id=$1`, orgID).Scan(&policies, &versions); err != nil {
		t.Fatal(err)
	}
	if policies != 1 || versions != 1 {
		t.Fatalf("race left %d heads and %d versions", policies, versions)
	}
}

func TestProjectionLockFencingAndConcurrentAcquire(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	orgID := fixture.orgs[0]
	const contenders = 8
	start := make(chan struct{})
	leases := make(chan ProjectionLease, contenders)
	errs := make(chan error, contenders)
	var wg sync.WaitGroup
	for index := 0; index < contenders; index++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			<-start
			lease, err := fixture.store.AcquireProjectionLock(context.Background(), orgID, string(rune('a'+index)), time.Minute)
			leases <- lease
			errs <- err
		}(index)
	}
	close(start)
	wg.Wait()
	close(leases)
	close(errs)
	var winner ProjectionLease
	var successes, conflicts int
	for err := range errs {
		if err == nil {
			successes++
		} else if errors.Is(err, ErrConflict) {
			conflicts++
		} else {
			t.Fatalf("unexpected lock error: %v", err)
		}
	}
	for lease := range leases {
		if lease.Token != "" {
			winner = lease
		}
	}
	if successes != 1 || conflicts != contenders-1 || winner.Token == "" {
		t.Fatalf("lock outcomes = %d success, %d conflict, winner %+v", successes, conflicts, winner)
	}
	if _, err := fixture.store.AcquireProjectionLock(context.Background(), orgID, "blocked", time.Minute); !errors.Is(err, ErrConflict) {
		t.Fatalf("active lock was reacquired: %v", err)
	}
	if _, err := fixture.store.RenewProjectionLock(context.Background(), winner, time.Minute); err != nil {
		t.Fatalf("renew current lock: %v", err)
	}
	if _, err := fixture.database.Pool.Exec(context.Background(), `UPDATE iam_projection_status SET lock_expires_at=now()-interval '1 second' WHERE org_id=$1`, orgID); err != nil {
		t.Fatal(err)
	}
	replacement, err := fixture.store.AcquireProjectionLock(context.Background(), orgID, "replacement", time.Minute)
	if err != nil {
		t.Fatalf("expired lock was not reacquired: %v", err)
	}
	if _, err := fixture.store.RenewProjectionLock(context.Background(), winner, time.Minute); !errors.Is(err, ErrProjectionLockLost) {
		t.Fatalf("stale token renewed: %v", err)
	}
	if err := fixture.store.RecordProjectionConverged(context.Background(), winner, 0, "", "", ""); !errors.Is(err, ErrProjectionLockLost) {
		t.Fatalf("stale token recorded convergence: %v", err)
	}
	if err := fixture.store.ReleaseProjectionLock(context.Background(), winner); !errors.Is(err, ErrProjectionLockLost) {
		t.Fatalf("stale token released replacement lock: %v", err)
	}
	if err := fixture.store.RecordProjectionConverged(context.Background(), replacement, 0, "", "", ""); err != nil {
		t.Fatalf("current token convergence: %v", err)
	}
	status, err := fixture.store.GetProjectionStatus(context.Background(), orgID)
	if err != nil || status.State != ProjectionConverged || status.LockToken != "" || status.AppliedPolicyRevision != 0 {
		t.Fatalf("converged status = %+v, %v", status, err)
	}
}

func TestProjectionFailureIsBoundedAndClearsLock(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	orgID := fixture.orgs[0]
	lease, err := fixture.store.AcquireProjectionLock(context.Background(), orgID, "worker", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	message := "  inventory failed\n" + strings.Repeat("sensitive-detail", 400) + "\t  "
	if err := fixture.store.RecordProjectionFailure(context.Background(), lease, 0, message); err != nil {
		t.Fatal(err)
	}
	status, err := fixture.store.GetProjectionStatus(context.Background(), orgID)
	if err != nil || status.State != ProjectionFailed || status.RetryCount != 1 || status.LockToken != "" {
		t.Fatalf("failed status = %+v, %v", status, err)
	}
	if len(status.LastError) > 4096 || strings.ContainsAny(status.LastError, "\r\n\t") {
		t.Fatalf("unsanitized error length/content = %d/%q", len(status.LastError), status.LastError)
	}
}

func TestClusterAccessGrantLifecycleAndCrossOrgBoundary(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	orgID := fixture.orgs[0]
	grant, err := fixture.store.CreateClusterAccessGrant(context.Background(), orgID, "cluster-a", "developers", ClusterAccessEditor, "alice")
	if err != nil || grant.State != GrantProposed || grant.Revision != 1 || grant.ConfirmedAt != nil {
		t.Fatalf("proposal = %+v, %v", grant, err)
	}
	grant, err = fixture.store.AdjustClusterAccessGrant(context.Background(), orgID, grant.ID, ClusterAccessViewer, 1, "alice")
	if err != nil || grant.Profile != ClusterAccessViewer || grant.Revision != 2 {
		t.Fatalf("adjusted grant = %+v, %v", grant, err)
	}
	grant, err = fixture.store.ConfirmClusterAccessGrant(context.Background(), orgID, grant.ID, 2, "security-admin")
	if err != nil || grant.State != GrantConfirmed || grant.Revision != 3 || grant.ConfirmedAt == nil {
		t.Fatalf("confirmed grant = %+v, %v", grant, err)
	}
	grant, err = fixture.store.DeactivateClusterAccessGrant(context.Background(), orgID, grant.ID, 3)
	if err != nil || grant.State != GrantDeactivated || grant.Revision != 4 || grant.DeactivatedAt == nil {
		t.Fatalf("deactivated grant = %+v, %v", grant, err)
	}
	grants, err := fixture.store.ListClusterAccessGrants(context.Background(), orgID)
	if err != nil || len(grants) != 1 || grants[0].TeamID != fixture.teamIDs[orgID]["developers"] {
		t.Fatalf("grant list = %+v, %v", grants, err)
	}
	if _, err := fixture.store.CreateClusterAccessGrant(context.Background(), orgID, "cluster-b", "developers", ClusterAccessAdmin, "alice"); !errors.Is(err, ErrInvalidReference) {
		t.Fatalf("cross-org grant error = %v", err)
	}
}

func TestConcurrentGrantConfirmationHasOneWinner(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	orgID := fixture.orgs[0]
	grant, err := fixture.store.CreateClusterAccessGrant(context.Background(), orgID, "cluster-a", "developers", ClusterAccessEditor, "alice")
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for _, actor := range []string{"admin-a", "admin-b"} {
		wg.Add(1)
		go func(actor string) {
			defer wg.Done()
			<-start
			_, err := fixture.store.ConfirmClusterAccessGrant(context.Background(), orgID, grant.ID, 1, actor)
			errs <- err
		}(actor)
	}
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
			t.Fatalf("unexpected confirmation error: %v", err)
		}
	}
	if successes != 1 || stale != 1 {
		t.Fatalf("confirmation outcomes = %d/%d", successes, stale)
	}
	grants, _ := fixture.store.ListClusterAccessGrants(context.Background(), orgID)
	if len(grants) != 1 || grants[0].State != GrantConfirmed || grants[0].Revision != 2 {
		t.Fatalf("grants after race = %+v", grants)
	}
}
