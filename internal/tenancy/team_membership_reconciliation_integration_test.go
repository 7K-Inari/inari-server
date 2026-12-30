//go:build integration

package tenancy_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/outboxtest"
	"github.com/7K-Inari/inari-server/internal/types"
)

func deliverTenancyAuthzOutbox(t *testing.T, database *db.DB) {
	t.Helper()
	dispatcher := outboxtest.Dispatcher(t, database, 10*time.Millisecond,
		audit.Named("authz-tuple-writer", authz.NewTupleWriter(&recordingStore{})))
	if err := outboxtest.DispatchOnce(context.Background(), dispatcher); err != nil {
		t.Fatal(err)
	}
}

type openFGATeamFixture struct {
	database   *db.DB
	idp        *fakeIdP
	svc        *tenancy.Service
	org        *types.Organization
	team       types.Team
	activeTeam types.Team
	fga        *authz.OpenFGAStore
	dispatcher *audit.Worker
}

func newOpenFGATeamFixture(t *testing.T) *openFGATeamFixture {
	t.Helper()
	ctx := context.Background()
	database := setupDB(t)
	idp := newFakeIdP()
	for _, userID := range []string{"user-1", "user-2", "active-user"} {
		idp.users[userID] = true
	}
	svc := tenancy.NewService(database, idp, tenancy.NewStore(), audit.NewStore())
	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	team, err := svc.CreatePureTeam(ctx, "user-1", "acme", "temporary")
	if err != nil {
		t.Fatal(err)
	}
	activeTeam, err := svc.CreatePureTeam(ctx, "user-1", "acme", "active-team")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.InviteMember(ctx, "user-1", "acme", "user-2", []string{team.Name}); err != nil {
		t.Fatal(err)
	}
	if err := svc.InviteMember(ctx, "user-1", "acme", "active-user", []string{activeTeam.Name}); err != nil {
		t.Fatal(err)
	}
	endpoint, err := testutil.SharedOpenFGA(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	if !strings.HasPrefix(endpoint, "http://") && !strings.HasPrefix(endpoint, "https://") {
		endpoint = "http://" + endpoint
	}
	store, err := authz.NewOpenFGAStore(ctx, endpoint, fmt.Sprintf("tenancy-team-sync-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	fixture := &openFGATeamFixture{
		database: database, idp: idp, svc: svc, org: org, team: *team, activeTeam: *activeTeam, fga: store,
	}
	fixture.dispatcher = outboxtest.Dispatcher(t, database, 10*time.Millisecond,
		audit.Named("authz-tuple-writer", authz.NewTupleWriter(store)))
	fixture.dispatch(t)
	fixture.requireAccess(t, "user-2", true)
	fixture.requireAccess(t, "active-user", true)
	return fixture
}

func (f *openFGATeamFixture) dispatch(t *testing.T) {
	t.Helper()
	if err := outboxtest.DispatchOnce(context.Background(), f.dispatcher); err != nil {
		t.Fatal(err)
	}
}

func (f *openFGATeamFixture) requireAccess(t *testing.T, userID string, want bool) {
	t.Helper()
	allowed, err := f.fga.Check(context.Background(), authz.UserObject(userID), authz.RelationTenantRead, authz.OrgObject(f.org.ID))
	if err != nil {
		t.Fatal(err)
	}
	if allowed != want {
		t.Fatalf("fresh V1 access for %s = %t, want %t", userID, allowed, want)
	}
}

func (f *openFGATeamFixture) ref(team types.Team) authz.TeamGroupRef {
	return authz.TeamGroupRef{
		TeamID: team.ID, OrgID: f.org.ID, RoleID: team.RoleID, Permissions: []string{authz.PermTenantRead}, GroupPath: team.KeycloakGroupPath,
	}
}

type fakeGroupUserLister struct{ idp *fakeIdP }

func (f fakeGroupUserLister) ListGroupMemberUsers(ctx context.Context, path string) ([]*types.User, error) {
	ids, err := f.idp.ListGroupMembers(ctx, path)
	if err != nil {
		return nil, err
	}
	users := make([]*types.User, 0, len(ids))
	for _, id := range ids {
		users = append(users, &types.User{ID: id, Email: id + "@example.com"})
	}
	return users, nil
}

func (f *openFGATeamFixture) syncer(store authz.Store) *authz.OrgTeamSync {
	return authz.NewOrgTeamSync(store, fakeGroupUserLister{idp: f.idp}, authz.TeamGroupListerFunc(func(context.Context) ([]authz.TeamGroupRef, error) {
		return []authz.TeamGroupRef{f.ref(f.team), f.ref(f.activeTeam)}, nil
	}), f.svc)
}

type gatedMembershipWriteStore struct {
	authz.Store
	object  string
	before  chan struct{}
	release chan struct{}
	once    sync.Once
}

func (s *gatedMembershipWriteStore) WriteTuples(ctx context.Context, tuples []authz.Tuple) error {
	matched := false
	for _, tuple := range tuples {
		if tuple.Object == s.object && tuple.Relation == authz.RelationMember {
			matched = true
			break
		}
	}
	if matched {
		s.once.Do(func() { close(s.before) })
		select {
		case <-s.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return s.Store.WriteTuples(ctx, tuples)
}

func waitRetirementOrOrganizationLock(t *testing.T, database *db.DB, result <-chan error) (bool, error) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		select {
		case err := <-result:
			return true, err
		default:
		}
		var waiting bool
		if err := database.Pool.QueryRow(context.Background(), `SELECT EXISTS(
			SELECT 1 FROM pg_stat_activity
			WHERE datname=current_database() AND pid<>pg_backend_pid()
			  AND wait_event_type='Lock'
			  AND query LIKE 'SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE%')`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			return false, nil
		}
		if time.Now().After(deadline) {
			t.Fatal("retirement neither completed nor reached the organization lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestOrgTeamSyncRetirementReactivationNeverRevivesStaleAccess(t *testing.T) {
	fixture := newOpenFGATeamFixture(t)
	ctx := context.Background()
	staleTuple, err := authz.MembershipTuple("user-2", fixture.team.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.fga.DeleteTuples(ctx, []authz.Tuple{staleTuple}); err != nil {
		t.Fatal(err)
	}
	gated := &gatedMembershipWriteStore{
		Store: fixture.fga, object: authz.TeamObject(fixture.team.ID), before: make(chan struct{}), release: make(chan struct{}),
	}
	syncResult := make(chan error, 1)
	go func() { syncResult <- fixture.syncer(gated).SyncOnce(ctx) }()
	select {
	case <-gated.before:
	case <-time.After(15 * time.Second):
		t.Fatal("team sync did not reach the gated membership write")
	}

	deleteResult := make(chan error, 1)
	go func() { deleteResult <- fixture.svc.DeleteTeam(ctx, "user-1", "acme", fixture.team.Name) }()
	retiredBeforeWrite, err := waitRetirementOrOrganizationLock(t, fixture.database, deleteResult)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("retirement cleanup completed before tuple write: %t", retiredBeforeWrite)
	if retiredBeforeWrite {
		// Force the legacy unsafe ordering: retirement cleanup completes before
		// the already-attempted membership write is released.
		fixture.dispatch(t)
	}
	close(gated.release)
	syncErr := <-syncResult
	if retiredBeforeWrite {
		if !errors.Is(syncErr, tenancy.ErrTeamNotFound) {
			t.Fatalf("late sync after retirement error = %v, want ErrTeamNotFound", syncErr)
		}
	} else {
		if syncErr != nil {
			t.Fatalf("organization-locked sync failed: %v", syncErr)
		}
		if err := <-deleteResult; err != nil {
			t.Fatal(err)
		}
		if _, err := fixture.svc.CreatePureTeam(ctx, "user-1", "acme", fixture.team.Name); !errors.Is(err, tenancy.ErrTeamDeletionPending) {
			t.Fatalf("reactivation before delivered retraction = %v, want ErrTeamDeletionPending", err)
		}
		fixture.dispatch(t)
	}

	recreated, err := fixture.svc.CreatePureTeam(ctx, "user-1", "acme", fixture.team.Name)
	if err != nil {
		t.Fatalf("reactivate after delivered retraction: %v", err)
	}
	if recreated.ID != fixture.team.ID {
		t.Fatalf("reactivated team ID = %s, want stable %s", recreated.ID, fixture.team.ID)
	}
	fixture.dispatch(t)
	tuples, err := fixture.fga.ReadTuples(ctx, authz.TeamObject(fixture.team.ID), authz.RelationMember)
	if err != nil {
		t.Fatal(err)
	}
	if len(tuples) != 0 {
		t.Fatalf("stale membership survived retirement/reactivation: %+v", tuples)
	}
	fixture.requireAccess(t, "user-2", false)
	fixture.requireAccess(t, "active-user", true)
}

func TestSyncTeamMembersRetirementBeforeApplyDoesNotWrite(t *testing.T) {
	fixture := newOpenFGATeamFixture(t)
	ctx := context.Background()
	if err := fixture.svc.DeleteTeam(ctx, "user-1", "acme", fixture.team.Name); err != nil {
		t.Fatal(err)
	}
	fixture.dispatch(t)
	applies, compensations := 0, 0
	reconciliation := authz.TeamMembershipReconciliation{
		Apply: func(context.Context) error {
			applies++
			return nil
		},
		Compensate: func(context.Context) error {
			compensations++
			return nil
		},
	}
	err := fixture.svc.SyncTeamMembers(ctx, fixture.ref(fixture.team), []*types.User{{ID: "user-2"}}, reconciliation)
	if !errors.Is(err, tenancy.ErrTeamNotFound) || applies != 0 || compensations != 0 {
		t.Fatalf("sync after delivered retirement = %v, applies=%d compensations=%d", err, applies, compensations)
	}
	if _, err := fixture.svc.CreatePureTeam(ctx, "user-1", "acme", fixture.team.Name); err != nil {
		t.Fatal(err)
	}
	fixture.dispatch(t)
	fixture.requireAccess(t, "user-2", false)
	fixture.requireAccess(t, "active-user", true)
}

func TestTeamReactivationWaitsForRetractionCrashRedelivery(t *testing.T) {
	fixture := newOpenFGATeamFixture(t)
	ctx := context.Background()
	if err := fixture.svc.DeleteTeam(ctx, "user-1", "acme", fixture.team.Name); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.svc.CreatePureTeam(ctx, "user-1", "acme", fixture.team.Name); !errors.Is(err, tenancy.ErrTeamDeletionPending) {
		t.Fatalf("reactivation before cleanup = %v, want ErrTeamDeletionPending", err)
	}
	var eventID int64
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT id FROM outbox
		WHERE org_id=$1 AND event_type='team.deleted' AND payload->>'teamId'=$2
		ORDER BY id DESC LIMIT 1`, fixture.org.ID, fixture.team.ID).Scan(&eventID); err != nil {
		t.Fatal(err)
	}
	handler := audit.Named("authz-tuple-writer", authz.NewTupleWriter(fixture.fga))
	claim, err := outboxtest.CrashBeforeOutcome(ctx, fixture.database, handler)
	if err != nil {
		t.Fatal(err)
	}
	if claim.Event.ID != eventID {
		t.Fatalf("crash harness claimed event %d, want team.deleted %d", claim.Event.ID, eventID)
	}
	if _, err := fixture.svc.CreatePureTeam(ctx, "user-1", "acme", fixture.team.Name); !errors.Is(err, tenancy.ErrTeamDeletionPending) {
		t.Fatalf("reactivation after process loss = %v, want ErrTeamDeletionPending", err)
	}
	fixture.dispatch(t)
	var status string
	var attempts int
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT status,attempts FROM outbox_deliveries
		WHERE outbox_event_id=$1 AND handler_name='authz-tuple-writer'`, eventID).Scan(&status, &attempts); err != nil {
		t.Fatal(err)
	}
	if status != "delivered" || attempts < 2 {
		t.Fatalf("retracted delivery after redelivery = %s/%d, want delivered with retry", status, attempts)
	}
	if _, err := fixture.svc.CreatePureTeam(ctx, "user-1", "acme", fixture.team.Name); err != nil {
		t.Fatalf("reactivation after redelivery: %v", err)
	}
	fixture.dispatch(t)
	fixture.requireAccess(t, "user-2", false)
	fixture.requireAccess(t, "active-user", true)
}

func TestTeamReactivationDeadLetterRequiresReplay(t *testing.T) {
	fixture := newOpenFGATeamFixture(t)
	ctx := context.Background()
	if err := fixture.svc.DeleteTeam(ctx, "user-1", "acme", fixture.team.Name); err != nil {
		t.Fatal(err)
	}
	var eventID int64
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT id FROM outbox
		WHERE org_id=$1 AND event_type='team.deleted' AND payload->>'teamId'=$2
		ORDER BY id DESC LIMIT 1`, fixture.org.ID, fixture.team.ID).Scan(&eventID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.database.Pool.Exec(ctx, `INSERT INTO outbox_deliveries(outbox_event_id,handler_name,status,completed_at)
		VALUES ($1,'authz-tuple-writer','dead_letter',now())`, eventID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.svc.CreatePureTeam(ctx, "user-1", "acme", fixture.team.Name); !errors.Is(err, tenancy.ErrTeamDeletionPending) {
		t.Fatalf("reactivation with dead-lettered retraction = %v, want ErrTeamDeletionPending", err)
	}
	result, err := fixture.dispatcher.Replay(ctx, audit.ReplayRequest{EventIDs: []int64{eventID}, Handlers: []string{"authz-tuple-writer"}, Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if result.Requeued != 1 {
		t.Fatalf("replay result = %+v, want one requeued retraction", result)
	}
	fixture.dispatch(t)
	if _, err := fixture.svc.CreatePureTeam(ctx, "user-1", "acme", fixture.team.Name); err != nil {
		t.Fatalf("reactivation after replay: %v", err)
	}
	fixture.dispatch(t)
	fixture.requireAccess(t, "user-2", false)
	fixture.requireAccess(t, "active-user", true)
}

func TestSyncTeamMembersCompensatesCurrentOperationFailures(t *testing.T) {
	t.Run("apply error", func(t *testing.T) {
		fixture := newOpenFGATeamFixture(t)
		tuple, err := authz.MembershipTuple("projected-user", fixture.team.ID)
		if err != nil {
			t.Fatal(err)
		}
		compensations := 0
		reconciliation := authz.TeamMembershipReconciliation{
			Apply: func(ctx context.Context) error {
				if err := fixture.fga.WriteTuples(ctx, []authz.Tuple{tuple}); err != nil {
					return err
				}
				return errors.New("injected apply failure")
			},
			Compensate: func(ctx context.Context) error {
				compensations++
				return fixture.fga.DeleteTuples(ctx, []authz.Tuple{tuple})
			},
		}
		err = fixture.svc.SyncTeamMembers(context.Background(), fixture.ref(fixture.team), []*types.User{{ID: "projected-user"}}, reconciliation)
		if err == nil || !strings.Contains(err.Error(), "injected apply failure") || compensations != 1 {
			t.Fatalf("apply failure = %v, compensations=%d", err, compensations)
		}
		fixture.requireMembershipAbsent(t, tuple, "projected-user")
		fixture.requireAccess(t, "active-user", true)
	})

	t.Run("post apply validation", func(t *testing.T) {
		fixture := newOpenFGATeamFixture(t)
		tuple, err := authz.MembershipTuple("projected-user", fixture.team.ID)
		if err != nil {
			t.Fatal(err)
		}
		compensations := 0
		reconciliation := authz.TeamMembershipReconciliation{
			Apply: func(ctx context.Context) error {
				if err := fixture.fga.WriteTuples(ctx, []authz.Tuple{tuple}); err != nil {
					return err
				}
				_, err := fixture.database.Pool.Exec(ctx, `UPDATE teams SET deleted_at=now() WHERE id=$1`, fixture.team.ID)
				return err
			},
			Compensate: func(ctx context.Context) error {
				compensations++
				return fixture.fga.DeleteTuples(ctx, []authz.Tuple{tuple})
			},
		}
		err = fixture.svc.SyncTeamMembers(context.Background(), fixture.ref(fixture.team), []*types.User{{ID: "projected-user"}}, reconciliation)
		if !errors.Is(err, tenancy.ErrTeamNotFound) || compensations != 1 {
			t.Fatalf("post-validation failure = %v, compensations=%d", err, compensations)
		}
		fixture.requireMembershipAbsent(t, tuple, "projected-user")
		fixture.requireAccess(t, "active-user", true)
	})

	t.Run("pure projection error", func(t *testing.T) {
		fixture := newOpenFGATeamFixture(t)
		if _, err := fixture.database.Pool.Exec(context.Background(), `CREATE FUNCTION reject_projection_user() RETURNS trigger AS $$
			BEGIN RAISE EXCEPTION 'injected projection failure'; END $$ LANGUAGE plpgsql;
			CREATE TRIGGER reject_projection_user BEFORE INSERT OR UPDATE ON users
			FOR EACH ROW WHEN (NEW.id='fail-user') EXECUTE FUNCTION reject_projection_user()`); err != nil {
			t.Fatal(err)
		}
		projectedTuple, err := authz.MembershipTuple("projected-user", fixture.team.ID)
		if err != nil {
			t.Fatal(err)
		}
		failedTuple, err := authz.MembershipTuple("fail-user", fixture.team.ID)
		if err != nil {
			t.Fatal(err)
		}
		compensations := 0
		reconciliation := authz.TeamMembershipReconciliation{
			Apply: func(ctx context.Context) error {
				return fixture.fga.WriteTuples(ctx, []authz.Tuple{projectedTuple, failedTuple})
			},
			Compensate: func(ctx context.Context) error {
				compensations++
				return fixture.fga.DeleteTuples(ctx, []authz.Tuple{projectedTuple, failedTuple})
			},
		}
		err = fixture.svc.SyncTeamMembers(context.Background(), fixture.ref(fixture.team), []*types.User{{ID: "projected-user"}, {ID: "fail-user"}}, reconciliation)
		if err == nil || !strings.Contains(err.Error(), "injected projection failure") || compensations != 1 {
			t.Fatalf("projection failure = %v, compensations=%d", err, compensations)
		}
		fixture.requireMembershipAbsent(t, projectedTuple, "projected-user")
		fixture.requireMembershipAbsent(t, failedTuple, "fail-user")
		fixture.requireAccess(t, "active-user", true)
	})
}

func (f *openFGATeamFixture) requireMembershipAbsent(t *testing.T, tuple authz.Tuple, userID string) {
	t.Helper()
	tuples, err := f.fga.ReadTuples(context.Background(), authz.TeamObject(f.team.ID), authz.RelationMember)
	if err != nil {
		t.Fatal(err)
	}
	for _, current := range tuples {
		if current == tuple {
			t.Fatalf("tuple was not compensated: %+v", tuple)
		}
	}
	var rows int
	if err := f.database.Pool.QueryRow(context.Background(), `SELECT count(*) FROM team_memberships
		WHERE org_id=$1 AND team_id=$2 AND user_id=$3`, f.org.ID, f.team.ID, userID).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 0 {
		t.Fatalf("pure projection retained %d rows for %s after compensation", rows, userID)
	}
}

func TestSyncTeamMembersCompensationFailureRecoversThroughRetirement(t *testing.T) {
	fixture := newOpenFGATeamFixture(t)
	if _, err := fixture.database.Pool.Exec(context.Background(), `CREATE FUNCTION reject_projection_user() RETURNS trigger AS $$
		BEGIN RAISE EXCEPTION 'injected projection failure'; END $$ LANGUAGE plpgsql;
		CREATE TRIGGER reject_projection_user BEFORE INSERT OR UPDATE ON users
		FOR EACH ROW WHEN (NEW.id='fail-user') EXECUTE FUNCTION reject_projection_user()`); err != nil {
		t.Fatal(err)
	}
	tuple, err := authz.MembershipTuple("fail-user", fixture.team.ID)
	if err != nil {
		t.Fatal(err)
	}
	reconciliation := authz.TeamMembershipReconciliation{
		Apply: func(ctx context.Context) error {
			return fixture.fga.WriteTuples(ctx, []authz.Tuple{tuple})
		},
		Compensate: func(context.Context) error { return errors.New("compensation unavailable") },
	}
	err = fixture.svc.SyncTeamMembers(context.Background(), fixture.ref(fixture.team), []*types.User{{ID: "fail-user"}}, reconciliation)
	if err == nil || !strings.Contains(err.Error(), "injected projection failure") || !strings.Contains(err.Error(), "compensation unavailable") {
		t.Fatalf("projection/compensation errors = %v, want both causes", err)
	}
	var projectedRows int
	if err := fixture.database.Pool.QueryRow(context.Background(), `SELECT count(*) FROM team_memberships
		WHERE org_id=$1 AND team_id=$2 AND user_id='fail-user'`, fixture.org.ID, fixture.team.ID).Scan(&projectedRows); err != nil {
		t.Fatal(err)
	}
	if projectedRows != 0 {
		t.Fatalf("projection rollback retained %d rows", projectedRows)
	}
	fixture.requireAccess(t, "active-user", true)
	if err := fixture.svc.DeleteTeam(context.Background(), "user-1", "acme", fixture.team.Name); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.svc.CreatePureTeam(context.Background(), "user-1", "acme", fixture.team.Name); !errors.Is(err, tenancy.ErrTeamDeletionPending) {
		t.Fatalf("reactivation before uncertain-cleanup recovery = %v, want ErrTeamDeletionPending", err)
	}
	fixture.dispatch(t)
	if _, err := fixture.svc.CreatePureTeam(context.Background(), "user-1", "acme", fixture.team.Name); err != nil {
		t.Fatalf("reactivation after retirement cleanup: %v", err)
	}
	fixture.dispatch(t)
	tuples, err := fixture.fga.ReadTuples(context.Background(), authz.TeamObject(fixture.team.ID), authz.RelationMember)
	if err != nil {
		t.Fatal(err)
	}
	for _, current := range tuples {
		if current == tuple {
			t.Fatalf("compensation failure survived retirement cleanup: %+v", current)
		}
	}
	fixture.requireAccess(t, "user-2", false)
	fixture.requireAccess(t, "active-user", true)
}

func TestTeamReactivationRepeatedConcurrentLifecycle(t *testing.T) {
	fixture := newOpenFGATeamFixture(t)
	ctx := context.Background()
	for cycle := 0; cycle < 4; cycle++ {
		if cycle > 0 {
			if err := fixture.svc.InviteMember(ctx, "user-1", "acme", "user-2", []string{fixture.team.Name}); err != nil {
				t.Fatal(err)
			}
			fixture.dispatch(t)
			fixture.requireAccess(t, "user-2", true)
		}
		syncResult := make(chan error, 1)
		go func() { syncResult <- fixture.syncer(fixture.fga).SyncOnce(ctx) }()
		if err := fixture.svc.DeleteTeam(ctx, "user-1", "acme", fixture.team.Name); err != nil {
			t.Fatalf("cycle %d retirement: %v", cycle, err)
		}
		if err := <-syncResult; err != nil && !errors.Is(err, tenancy.ErrTeamNotFound) {
			t.Fatalf("cycle %d concurrent sync: %v", cycle, err)
		}
		if _, err := fixture.svc.CreatePureTeam(ctx, "user-1", "acme", fixture.team.Name); !errors.Is(err, tenancy.ErrTeamDeletionPending) {
			t.Fatalf("cycle %d early reactivation = %v, want ErrTeamDeletionPending", cycle, err)
		}
		fixture.dispatch(t)
		if _, err := fixture.svc.CreatePureTeam(ctx, "user-1", "acme", fixture.team.Name); err != nil {
			t.Fatalf("cycle %d reactivation: %v", cycle, err)
		}
		fixture.dispatch(t)
		fixture.requireAccess(t, "user-2", false)
		fixture.requireAccess(t, "active-user", true)
	}
}
