//go:build integration

package tenancy_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/testutil/outboxtest"
	"github.com/7K-Inari/inari-server/internal/types"
	"github.com/jackc/pgx/v5"
)

// fakeGate captures the lifecycle approval request and returns a fixed id.
type fakeGate struct {
	nextID   int
	requests []fakeGateRequest
}

type fakeGateRequest struct {
	orgID, action, requester string
	context                  json.RawMessage
}

func (g *fakeGate) RequestLifecycleApproval(_ context.Context, orgID, action, requester string, c json.RawMessage) (string, error) {
	g.nextID++
	g.requests = append(g.requests, fakeGateRequest{orgID, action, requester, c})
	return fmt.Sprintf("appr-%d", g.nextID), nil
}

// fakeRevoker records force-revoked clusters.
type fakeRevoker struct {
	clusters []types.Cluster
	revoked  []string
}

func (f *fakeRevoker) ListClusters(context.Context, string) ([]types.Cluster, error) {
	return f.clusters, nil
}
func (f *fakeRevoker) RevokeCluster(_ context.Context, _, clusterID string) error {
	f.revoked = append(f.revoked, clusterID)
	return nil
}

// recordingProjection records semantic cleanup and can fail until retry.
type recordingProjection struct {
	orgIDs []string
	fail   bool
}

func (r *recordingProjection) ReprojectOrganization(_ context.Context, orgID string) (iam.ProjectionReport, error) {
	if r.fail {
		return iam.ProjectionReport{}, errors.New("fga unavailable")
	}
	r.orgIDs = append(r.orgIDs, orgID)
	return iam.ProjectionReport{}, nil
}

// fakeApprovalLoader serves a stored approval for the resume handler.
type fakeApprovalLoader struct{ req *types.ApprovalRequest }

func (f fakeApprovalLoader) Get(context.Context, string, string) (*types.ApprovalRequest, error) {
	return f.req, nil
}

// TestTenantDeletionResumeSkipsUndecided pins the live data-loss bug from
// run 423ffd13: a requested-but-undecided decommission must survive any
// number of boot/lease-failover resume scans and must refuse a direct Run.
// Before the fix, the row was created in state "deleting", the startup
// scan returned every row, and the next server restart executed the full
// teardown without any approval decision.
func TestTenantDeletionResumeSkipsUndecided(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	store := tenancy.NewStore()
	auditStore := audit.NewStore()
	gate := &fakeGate{}
	rec := &recordingProjection{}
	svc := tenancy.NewService(database, idp, store, auditStore).WithDeletionApprovalGate(gate)
	deleter := tenancy.NewSemanticDeleter(database, idp, store, auditStore, rec, nil, slog.Default())
	svc.WithDeleter(deleter)

	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme Corp")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DeleteTenant(ctx, "user-1", "acme", false, ""); err != nil {
		t.Fatal(err)
	}

	// The request-time row is awaiting its approval decision.
	del, err := store.GetTenantDeletion(ctx, database.Pool, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if del.State != types.TenantDeletionStateAwaitingApproval {
		t.Fatalf("state at request = %q, want awaiting_approval", del.State)
	}

	// Boot/lease-failover resume scans must not touch it.
	for range 3 {
		deleter.ResumePendingDeletions(ctx)
	}
	if _, err := store.GetOrganizationBySlug(ctx, database.Pool, "acme"); err != nil {
		t.Fatalf("org gone after resume scans without approval: %v", err)
	}
	idp.mu.Lock()
	_, orgExists := idp.orgs[org.KeycloakOrgID]
	idp.mu.Unlock()
	if !orgExists {
		t.Error("keycloak org deleted without approval")
	}
	del, err = store.GetTenantDeletion(ctx, database.Pool, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if del.State != types.TenantDeletionStateAwaitingApproval {
		t.Fatalf("state after resume scans = %q, want awaiting_approval", del.State)
	}
	if len(rec.orgIDs) != 0 {
		t.Errorf("IAM projection retracted without approval: %v", rec.orgIDs)
	}

	// A direct Run on an undecided row is refused outright.
	if err := deleter.Run(ctx, org.ID); err == nil {
		t.Fatal("Run on an awaiting_approval row: want error, got nil")
	}
	if _, err := store.GetOrganizationBySlug(ctx, database.Pool, "acme"); err != nil {
		t.Fatalf("org gone after refused Run: %v", err)
	}
}

func TestTenantDeletionHappyPath(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	store := tenancy.NewStore()
	auditStore := audit.NewStore()
	gate := &fakeGate{}
	rec := &recordingProjection{}
	svc := tenancy.NewService(database, idp, store, auditStore).WithDeletionApprovalGate(gate)
	deleter := tenancy.NewSemanticDeleter(database, idp, store, auditStore, rec, nil, slog.Default())
	svc.WithDeleter(deleter)

	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme Corp")
	if err != nil {
		t.Fatal(err)
	}
	if org.Status != types.OrgStatusActive {
		t.Fatalf("new org status = %q, want active", org.Status)
	}

	approvalID, err := svc.DeleteTenant(ctx, "user-1", "acme", false, "e2e cleanup")
	if err != nil {
		t.Fatalf("DeleteTenant: %v", err)
	}
	if approvalID != "appr-1" {
		t.Fatalf("approvalID = %q", approvalID)
	}
	if len(gate.requests) != 1 || gate.requests[0].action != types.ApprovalActionTenantDecommission {
		t.Fatalf("gate requests = %+v", gate.requests)
	}

	// Org is frozen immediately.
	frozen, err := store.GetOrganizationBySlug(ctx, database.Pool, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if frozen.Status != types.OrgStatusDeleting {
		t.Errorf("status = %q, want deleting", frozen.Status)
	}

	// Idempotent re-request returns the same approval id.
	again, err := svc.DeleteTenant(ctx, "user-1", "acme", false, "")
	if err != nil || again != approvalID {
		t.Errorf("idempotent re-request: id=%q err=%v", again, err)
	}

	// Approval granted: the decided handler transitions the row out of
	// awaiting_approval, then the teardown runs.
	if err := svc.MarkDeletionApproved(ctx, org.ID); err != nil {
		t.Fatal(err)
	}
	if err := deleter.Run(ctx, org.ID); err != nil {
		t.Fatalf("deleter.Run: %v", err)
	}

	// Org row and cascading children are gone.
	if _, err := store.GetOrganizationBySlug(ctx, database.Pool, "acme"); !errors.Is(err, tenancy.ErrOrgNotFound) {
		t.Errorf("org after teardown: err = %v, want ErrOrgNotFound", err)
	}
	countOrgRows := func(table, column string) int {
		var n int
		if err := database.Pool.QueryRow(ctx,
			fmt.Sprintf(`SELECT count(*) FROM %s WHERE %s = $1`, table, column), org.ID).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		return n
	}
	for table, col := range map[string]string{
		"organizations": "id", "teams": "org_id", "memberships": "org_id", "tenant_deletions": "org_id",
	} {
		if n := countOrgRows(table, col); n != 0 {
			t.Errorf("%s rows for org = %d, want 0", table, n)
		}
	}

	// Audit retained in the archive; live audit only holds tenant.deleted.
	var n int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_archive WHERE org_id = $1`, org.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Error("audit_archive is empty, want the org's archived audit rows")
	}
	var liveActions []string
	rows, err := database.Pool.Query(ctx, `SELECT action FROM audit_events WHERE org_id = $1`, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			t.Fatal(err)
		}
		liveActions = append(liveActions, a)
	}
	if len(liveActions) != 1 || liveActions[0] != "tenant.deleted" {
		t.Errorf("live audit actions = %v, want [tenant.deleted]", liveActions)
	}

	// This direct state-machine fixture has no approval-trigger outbox row, so
	// only tenant.deleted remains. The worker-level test below covers the retained
	// trigger exception, its delivered outcome, and terminal replay safety.
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE org_id = $1 AND event_type <> $2`, org.ID, types.EventTenantDeleted).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("pre-deletion outbox rows = %d, want 0 (archived)", n)
	}
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox_deliveries d
		JOIN outbox o ON o.id=d.outbox_event_id
		WHERE o.org_id=$1 AND o.event_type<>$2`, org.ID, types.EventTenantDeleted).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("pre-deletion delivery rows = %d, want 0 (cascaded)", n)
	}

	// The single ModelV2 projection path retracts the deleting organization's
	// complete current access before the desired-state row is removed.
	if len(rec.orgIDs) != 1 || rec.orgIDs[0] != org.ID {
		t.Errorf("reprojected organizations = %v, want [%s]", rec.orgIDs, org.ID)
	}

	// Keycloak org is gone.
	idp.mu.Lock()
	_, orgExists := idp.orgs[org.KeycloakOrgID]
	idp.mu.Unlock()
	if orgExists {
		t.Error("keycloak org still exists after teardown")
	}

	// Re-running is a no-op (row cascaded away).
	if err := deleter.Run(ctx, org.ID); err != nil {
		t.Errorf("second Run: %v", err)
	}
}

func TestTenantDeletionBlockersAndForce(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	store := tenancy.NewStore()
	auditStore := audit.NewStore()
	gate := &fakeGate{}
	rec := &recordingProjection{}
	revoker := &fakeRevoker{}
	svc := tenancy.NewService(database, idp, store, auditStore).WithDeletionApprovalGate(gate)
	deleter := tenancy.NewSemanticDeleter(database, idp, store, auditStore, rec, revoker, slog.Default())
	svc.WithDeleter(deleter)

	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme Corp")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx,
		`INSERT INTO clusters (id, org_id, name, state) VALUES ('c-1', $1, 'prod', 'active')`, org.ID); err != nil {
		t.Fatal(err)
	}
	revoker.clusters = []types.Cluster{{ID: "c-1", OrgID: org.ID, State: types.ClusterStateActive}}

	// Non-forced deletion is rejected with the dependency list.
	_, err = svc.DeleteTenant(ctx, "user-1", "acme", false, "")
	var depErr *tenancy.DependencyError
	if !errors.As(err, &depErr) {
		t.Fatalf("DeleteTenant err = %v, want DependencyError", err)
	}
	if len(depErr.Blockers) != 1 || depErr.Blockers[0].Kind != "cluster" || depErr.Blockers[0].ID != "c-1" {
		t.Errorf("blockers = %+v", depErr.Blockers)
	}
	// Org stays active after a rejected request.
	stillActive, _ := store.GetOrganizationBySlug(ctx, database.Pool, "acme")
	if stillActive.Status != types.OrgStatusActive {
		t.Errorf("status after rejected delete = %q, want active", stillActive.Status)
	}

	// Dry-run endpoint surface returns the same blockers.
	blockers, err := svc.DeletionDependencies(ctx, "acme")
	if err != nil || len(blockers) != 1 {
		t.Errorf("DeletionDependencies = %+v, %v", blockers, err)
	}

	// Force revokes the cluster as part of teardown.
	if _, err := svc.DeleteTenant(ctx, "user-1", "acme", true, "force"); err != nil {
		t.Fatalf("forced DeleteTenant: %v", err)
	}
	if err := svc.MarkDeletionApproved(ctx, org.ID); err != nil {
		t.Fatal(err)
	}
	if err := deleter.Run(ctx, org.ID); err != nil {
		t.Fatalf("deleter.Run: %v", err)
	}
	if len(revoker.revoked) != 1 || revoker.revoked[0] != "c-1" {
		t.Errorf("revoked = %v, want [c-1]", revoker.revoked)
	}
	var n int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM clusters WHERE org_id = $1`, org.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("clusters for org = %d, want 0", n)
	}
}

func TestTenantDeletionDeniedRestoresOrg(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	store := tenancy.NewStore()
	auditStore := audit.NewStore()
	gate := &fakeGate{}
	rec := &recordingProjection{}
	svc := tenancy.NewService(database, idp, store, auditStore).WithDeletionApprovalGate(gate)
	deleter := tenancy.NewSemanticDeleter(database, idp, store, auditStore, rec, nil, slog.Default())
	svc.WithDeleter(deleter)

	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme Corp")
	if err != nil {
		t.Fatal(err)
	}
	approvalID, err := svc.DeleteTenant(ctx, "user-1", "acme", false, "")
	if err != nil {
		t.Fatal(err)
	}

	spec, _ := json.Marshal(map[string]string{"orgId": org.ID, "slug": "acme"})
	loader := fakeApprovalLoader{req: &types.ApprovalRequest{
		ID: approvalID, OrgID: org.ID, Action: types.ApprovalActionTenantDecommission, Spec: spec,
	}}
	handler := tenancy.NewDeletionResumeHandler(svc, deleter, loader, slog.Default())
	payload, _ := json.Marshal(types.ApprovalPayload{
		OrgID: org.ID, ApprovalID: approvalID, State: types.ApprovalStateRejected,
	})
	if _, err := database.Pool.Exec(ctx, `INSERT INTO outbox(org_id,event_type,payload) VALUES($1,$2,$3)`, org.ID, types.EventApprovalDecided, payload); err != nil {
		t.Fatal(err)
	}
	namedHandler := audit.Named("tenant-deletion-resume", handler)
	if _, err := outboxtest.CrashBeforeOutcome(ctx, database, namedHandler); err != nil {
		t.Fatal(err)
	}
	dispatcher := outboxtest.Dispatcher(t, database, time.Millisecond, namedHandler)
	if err := outboxtest.DispatchOnce(ctx, dispatcher); err != nil {
		t.Fatal(err)
	}
	if _, err := dispatcher.ReplayAll(ctx, nil, 20); err != nil {
		t.Fatal(err)
	}
	if err := outboxtest.DispatchOnce(ctx, dispatcher); err != nil {
		t.Fatal(err)
	}

	restored, err := store.GetOrganizationBySlug(ctx, database.Pool, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if restored.Status != types.OrgStatusActive {
		t.Errorf("status after denial = %q, want active", restored.Status)
	}
	if _, err := store.GetTenantDeletion(ctx, database.Pool, org.ID); !errors.Is(err, tenancy.ErrDeletionNotFound) {
		t.Errorf("deletion row after denial: err = %v, want ErrDeletionNotFound", err)
	}
	var n int
	if err := database.Pool.QueryRow(ctx,
		`SELECT count(*) FROM audit_events WHERE org_id = $1 AND action = 'tenant.decommission_denied'`, org.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("denial audit rows = %d, want 1", n)
	}
	// The restore emits tenant.restored for current-state reprojection. The
	// legacy snapshot remains in the immutable event payload for compatibility.
	var restoredPayload []byte
	if err := database.Pool.QueryRow(ctx,
		`SELECT payload FROM outbox WHERE org_id = $1 AND event_type = 'tenant.restored'`, org.ID).Scan(&restoredPayload); err != nil {
		t.Fatalf("tenant.restored outbox row: %v", err)
	}
	var rp types.TenantDeletingPayload
	if err := json.Unmarshal(restoredPayload, &rp); err != nil {
		t.Fatal(err)
	}
	if rp.OrgID != org.ID || len(rp.Teams) == 0 {
		t.Errorf("restored snapshot = %+v, want org %q with its teams", rp, org.ID)
	}
}

// TestTenantDeletionCancelledRestoresOrg covers the abort path: the
// requester withdraws the pending decommission approval and the org must
// come back active with the deletion row removed and a restore event.
func TestTenantDeletionCancelledRestoresOrg(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	store := tenancy.NewStore()
	auditStore := audit.NewStore()
	gate := &fakeGate{}
	rec := &recordingProjection{}
	svc := tenancy.NewService(database, idp, store, auditStore).WithDeletionApprovalGate(gate)
	deleter := tenancy.NewSemanticDeleter(database, idp, store, auditStore, rec, nil, slog.Default())
	svc.WithDeleter(deleter)

	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme Corp")
	if err != nil {
		t.Fatal(err)
	}
	approvalID, err := svc.DeleteTenant(ctx, "user-1", "acme", false, "")
	if err != nil {
		t.Fatal(err)
	}

	spec, _ := json.Marshal(map[string]string{"orgId": org.ID, "slug": "acme"})
	loader := fakeApprovalLoader{req: &types.ApprovalRequest{
		ID: approvalID, OrgID: org.ID, Action: types.ApprovalActionTenantDecommission, Spec: spec,
	}}
	handler := tenancy.NewDeletionResumeHandler(svc, deleter, loader, slog.Default())
	payload, _ := json.Marshal(types.ApprovalPayload{
		OrgID: org.ID, ApprovalID: approvalID, State: types.ApprovalStateCancelled,
	})
	if err := handler.Handle(ctx, &types.OutboxEvent{
		EventType: types.EventApprovalCancelled, Payload: payload,
	}); err != nil {
		t.Fatal(err)
	}

	restored, err := store.GetOrganizationBySlug(ctx, database.Pool, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if restored.Status != types.OrgStatusActive {
		t.Errorf("status after cancel = %q, want active", restored.Status)
	}
	if _, err := store.GetTenantDeletion(ctx, database.Pool, org.ID); !errors.Is(err, tenancy.ErrDeletionNotFound) {
		t.Errorf("deletion row after cancel: err = %v, want ErrDeletionNotFound", err)
	}
	var n int
	if err := database.Pool.QueryRow(ctx,
		`SELECT count(*) FROM audit_events WHERE org_id = $1 AND action = 'tenant.decommission_cancelled'`, org.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("cancel audit rows = %d, want 1", n)
	}
	if err := database.Pool.QueryRow(ctx,
		`SELECT count(*) FROM outbox WHERE org_id = $1 AND event_type = 'tenant.restored'`, org.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("tenant.restored outbox rows = %d, want 1", n)
	}
	if len(rec.orgIDs) != 0 {
		t.Errorf("resume handler must not reproject directly; got %v", rec.orgIDs)
	}
}

func TestTenantDeletionResumeAfterFailure(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	store := tenancy.NewStore()
	auditStore := audit.NewStore()
	gate := &fakeGate{}
	flaky := &recordingProjection{fail: true}
	svc := tenancy.NewService(database, idp, store, auditStore).WithDeletionApprovalGate(gate)
	deleter := tenancy.NewSemanticDeleter(database, idp, store, auditStore, flaky, nil, slog.Default())
	svc.WithDeleter(deleter)

	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme Corp")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DeleteTenant(ctx, "user-1", "acme", false, ""); err != nil {
		t.Fatal(err)
	}

	if err := svc.MarkDeletionApproved(ctx, org.ID); err != nil {
		t.Fatal(err)
	}
	// FGA cleanup fails: deletion flips to delete_failed and stops.
	if err := deleter.Run(ctx, org.ID); err == nil {
		t.Fatal("Run with failing FGA store: want error")
	}
	del, err := store.GetTenantDeletion(ctx, database.Pool, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if del.State != types.TenantDeletionStateFailed || del.LastError == "" {
		t.Errorf("deletion = %+v, want delete_failed with last_error", del)
	}
	if del.Step != "archive_audit" {
		t.Errorf("resumed step = %q, want archive_audit (fga_cleanup failed)", del.Step)
	}

	// Startup resume scan also surfaces the failure without crashing.
	deleter.ResumePendingDeletions(ctx)

	// Fix FGA and retry via the service: resumes at fga_cleanup, completes.
	flaky.fail = false
	final, err := svc.RetryDeletion(ctx, "acme")
	if err != nil {
		t.Fatalf("RetryDeletion: %v", err)
	}
	if final.State != types.OrgStatusDeleted {
		t.Errorf("final state = %q, want deleted", final.State)
	}
	if _, err := store.GetOrganizationBySlug(ctx, database.Pool, "acme"); !errors.Is(err, tenancy.ErrOrgNotFound) {
		t.Errorf("org after retry: err = %v, want ErrOrgNotFound", err)
	}
	if len(flaky.orgIDs) == 0 {
		t.Error("IAM access was not reprojected on retry")
	}
}

func TestAuditEventsStayAppendOnly(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	svc := tenancy.NewService(database, idp, tenancy.NewStore(), audit.NewStore())
	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme Corp")
	if err != nil {
		t.Fatal(err)
	}
	// Without the GUC the trigger still rejects deletes.
	if _, err := database.Pool.Exec(ctx, `DELETE FROM audit_events WHERE org_id = $1`, org.ID); err == nil {
		t.Fatal("DELETE on audit_events succeeded without the archive GUC, want append-only error")
	}
}

func TestDeleteTenantHTTP(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	store := tenancy.NewStore()
	auditStore := audit.NewStore()
	gate := &fakeGate{}
	rec := &recordingProjection{}
	svc := tenancy.NewService(database, idp, store, auditStore).WithDeletionApprovalGate(gate)
	svc.WithDeleter(tenancy.NewSemanticDeleter(database, idp, store, auditStore, rec, nil, slog.Default()))
	if _, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme"); err != nil {
		t.Fatal(err)
	}

	newServer := func(id *authn.Identity, gate relationGate) *httptest.Server {
		router, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), fixedValidator{id: id}, readyOK{})
		tenancy.NewHandler(svc, gate).RegisterRoutes(api)
		srv := httptest.NewServer(router)
		t.Cleanup(srv.Close)
		return srv
	}
	do := func(srv *httptest.Server, method, path, body string) (int, string) {
		req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer good")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw := make([]byte, 0, 4096)
		buf := make([]byte, 4096)
		for {
			n, err := resp.Body.Read(buf)
			raw = append(raw, buf[:n]...)
			if err != nil {
				break
			}
		}
		return resp.StatusCode, string(raw)
	}

	member := &authn.Identity{Subject: "user-1", Organizations: []string{"acme"}}
	stranger := &authn.Identity{Subject: "user-9", Organizations: []string{"other"}}
	adminSrv := newServer(member, relationGate{relation: "admin"})
	viewerSrv := newServer(member, relationGate{relation: authz.RelationTenantRead})
	strangerSrv := newServer(stranger, relationGate{relation: "admin"})

	// Coarse PEP: non-member rejected.
	if code, _ := do(strangerSrv, http.MethodDelete, "/api/v1/tenants/acme", `{}`); code != http.StatusForbidden {
		t.Errorf("stranger DELETE: got %d, want 403", code)
	}
	// Fine PEP: viewer cannot delete.
	if code, _ := do(viewerSrv, http.MethodDelete, "/api/v1/tenants/acme", `{}`); code != http.StatusForbidden {
		t.Errorf("viewer DELETE: got %d, want 403", code)
	}
	// Unknown org 404s.
	if code, _ := do(newServer(&authn.Identity{Subject: "user-1", Organizations: []string{"ghost"}}, relationGate{relation: "admin"}),
		http.MethodDelete, "/api/v1/tenants/ghost", `{}`); code != http.StatusNotFound {
		t.Errorf("ghost DELETE: got %d, want 404", code)
	}
	// Happy path: 202 with an approval id.
	code, body := do(adminSrv, http.MethodDelete, "/api/v1/tenants/acme", `{"reason":"cleanup"}`)
	if code != http.StatusAccepted {
		t.Fatalf("admin DELETE: got %d %s, want 202", code, body)
	}
	if !strings.Contains(body, `"approvalId":"appr-1"`) {
		t.Errorf("DELETE body = %s", body)
	}
	// GET reports the deleting status + progress.
	code, body = do(adminSrv, http.MethodGet, "/api/v1/tenants/acme", "")
	if code != http.StatusOK || !strings.Contains(body, `"status":"deleting"`) || !strings.Contains(body, `"deletion"`) {
		t.Errorf("GET deleting tenant: %d %s", code, body)
	}
	// Mutating routes reject writes on a deleting tenant.
	if code, _ := do(adminSrv, http.MethodPatch, "/api/v1/tenants/acme", `{"displayName":"X"}`); code != http.StatusConflict {
		t.Errorf("PATCH deleting tenant: got %d, want 409", code)
	}
	if code, _ := do(adminSrv, http.MethodPost, "/api/v1/tenants/acme/teams", `{"name":"x"}`); code != http.StatusConflict {
		t.Errorf("POST team on deleting tenant: got %d, want 409", code)
	}
	// Retry on a non-failed deletion is an error (500 surfaced; state guard).
	if code, _ := do(adminSrv, http.MethodPost, "/api/v1/tenants/acme/deletion:retry", ""); code == http.StatusAccepted {
		t.Error("retry on non-failed deletion: got 202, want error")
	}
}

func TestTenantDeletionOutboxProjectionSweep(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	store := tenancy.NewStore()
	auditStore := audit.NewStore()
	gate := &fakeGate{}
	rec := &recordingProjection{}
	svc := tenancy.NewService(database, idp, store, auditStore).WithDeletionApprovalGate(gate)
	svc.WithDeleter(tenancy.NewSemanticDeleter(database, idp, store, auditStore, rec, nil, slog.Default()))

	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme Corp")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DeleteTenant(ctx, "user-1", "acme", false, ""); err != nil {
		t.Fatal(err)
	}
	// The durable tenant.deleting event drives the same semantic projection
	// operation as the synchronous deletion step, never a raw-tuple writer.
	handler := audit.HandlerFunc{Types: []string{types.EventTenantDeleting}, Fn: func(ctx context.Context, event *types.OutboxEvent) error {
		if event.OrgID != org.ID {
			return errors.New("unexpected projection organization")
		}
		_, err := rec.ReprojectOrganization(ctx, event.OrgID)
		return err
	}}
	disp := outboxtest.Dispatcher(t, database, 50*time.Millisecond, audit.Named("iam-reprojection", handler))
	if err := outboxtest.DispatchOnce(ctx, disp); err != nil {
		t.Fatal(err)
	}
	if len(rec.orgIDs) != 1 || rec.orgIDs[0] != org.ID {
		t.Errorf("outbox reprojected organizations = %v, want [%s]", rec.orgIDs, org.ID)
	}
}

type deletionWorkerMetrics struct {
	retries     int
	delivered   int
	outcomeLost int
}

func (m *deletionWorkerMetrics) RecordDelivery(_ context.Context, _ string, outcome audit.DeliveryOutcome, _ time.Duration) {
	switch outcome {
	case audit.OutcomeDelivered:
		m.delivered++
	case audit.OutcomeLost:
		m.outcomeLost++
	}
}
func (m *deletionWorkerMetrics) RecordRetry(_ context.Context, _ string, reason audit.RetryReason) {
	if reason == audit.RetryHandlerError {
		m.retries++
	}
}
func (*deletionWorkerMetrics) RecordBacklog(context.Context, string, audit.BacklogSnapshot) {}
func (*deletionWorkerMetrics) RecordReplay(context.Context, string, string, int)            {}
func (*deletionWorkerMetrics) RecordRetention(context.Context, string, int)                 {}
func (*deletionWorkerMetrics) RecordListener(context.Context, string)                       {}

type removableApprovalLoader struct {
	req       *types.ApprovalRequest
	available bool
}

func (f *removableApprovalLoader) Get(context.Context, string, string) (*types.ApprovalRequest, error) {
	if !f.available {
		return nil, errors.New("approval row removed with deleted organization")
	}
	return f.req, nil
}

func TestTenantDeletionRetriesTransientFailureAfterArchive(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	store := tenancy.NewStore()
	auditStore := audit.NewStore()
	flaky := &recordingProjection{fail: true}
	svc := tenancy.NewService(database, idp, store, auditStore).WithDeletionApprovalGate(&fakeGate{})
	deleter := tenancy.NewSemanticDeleter(database, idp, store, auditStore, flaky, nil, slog.Default())
	svc.WithDeleter(deleter)
	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme Corp")
	if err != nil {
		t.Fatal(err)
	}
	approvalID, err := svc.DeleteTenant(ctx, "user-1", "acme", false, "")
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := json.Marshal(map[string]string{"orgId": org.ID, "slug": "acme"})
	loader := &removableApprovalLoader{available: true, req: &types.ApprovalRequest{
		ID: approvalID, OrgID: org.ID, Action: types.ApprovalActionTenantDecommission, Spec: spec,
	}}
	handler := tenancy.NewDeletionResumeHandler(svc, deleter, loader, slog.Default())
	payload, _ := json.Marshal(types.ApprovalPayload{
		OrgID: org.ID, ApprovalID: approvalID, State: types.ApprovalStateApproved,
	})
	var eventID int64
	if err := database.Pool.QueryRow(ctx, `INSERT INTO outbox(org_id,event_type,payload)
		VALUES($1,$2,$3) RETURNING id`, org.ID, types.EventApprovalDecided, payload).Scan(&eventID); err != nil {
		t.Fatal(err)
	}
	metrics := &deletionWorkerMetrics{}
	dispatcher := outboxtest.DispatcherWithOptions(t, database, time.Millisecond,
		[]audit.NamedHandler{audit.Named("tenant-deletion-resume", handler)},
		audit.WithJitterSource(func() float64 { return 0 }), audit.WithWorkerMetrics(metrics))
	if err := outboxtest.DispatchOnce(ctx, dispatcher); err != nil {
		t.Fatalf("first pass returned an infrastructure error: %v", err)
	}
	deletion, err := store.GetTenantDeletion(ctx, database.Pool, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if deletion.State != types.TenantDeletionStateFailed || deletion.Step != "archive_audit" {
		t.Fatalf("transient failure state = %+v, want delete_failed/archive_audit", deletion)
	}
	if metrics.retries != 1 || metrics.outcomeLost != 0 {
		t.Fatalf("transient failure metrics = retries %d, outcome_lost %d; want 1/0", metrics.retries, metrics.outcomeLost)
	}

	// Missing approval state while deletion is incomplete is not completion:
	// the worker must retain a retry rather than acknowledge the trigger.
	flaky.fail = false
	loader.available = false
	if err := outboxtest.DispatchOnce(ctx, dispatcher); err != nil {
		t.Fatal(err)
	}
	deletion, err = store.GetTenantDeletion(ctx, database.Pool, org.ID)
	if err != nil || deletion.State != types.TenantDeletionStateFailed {
		t.Fatalf("missing incomplete approval state = %+v, %v; want retained delete_failed", deletion, err)
	}
	if metrics.retries != 2 || metrics.delivered != 0 || metrics.outcomeLost != 0 {
		t.Fatalf("incomplete replay metrics = retries %d delivered %d outcome_lost %d; want 2/0/0", metrics.retries, metrics.delivered, metrics.outcomeLost)
	}

	// Recover the dependency, then simulate process loss after the terminal
	// deletion side effect but before its outcome. A fresh worker must recover
	// the expired claim without repeating the deletion or requiring the approval
	// row that cascaded with the organization.
	loader.available = true
	crashAfterRecovery := true
	crash := errors.New("simulated terminal deletion process loss")
	dispatcher = outboxtest.DispatcherWithOptions(t, database, time.Millisecond,
		[]audit.NamedHandler{audit.Named("tenant-deletion-resume", handler)},
		audit.WithJitterSource(func() float64 { return 0 }), audit.WithWorkerMetrics(metrics),
		audit.WithBeforeOutcome(func(claim audit.Claim) error {
			if crashAfterRecovery && claim.Event.ID == eventID {
				crashAfterRecovery = false
				return crash
			}
			return nil
		}))
	if err := outboxtest.DispatchOnce(ctx, dispatcher); !errors.Is(err, crash) {
		t.Fatalf("terminal recovery crash error = %v, want %v", err, crash)
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE outbox_deliveries SET lease_expires_at=now()-interval '1 second'
		WHERE outbox_event_id=$1 AND handler_name='tenant-deletion-resume'`, eventID); err != nil {
		t.Fatal(err)
	}
	loader.available = false
	survivor := outboxtest.DispatcherWithOptions(t, database, time.Millisecond,
		[]audit.NamedHandler{audit.Named("tenant-deletion-resume", handler)},
		audit.WithJitterSource(func() float64 { return 0 }), audit.WithWorkerMetrics(metrics))
	if err := outboxtest.DispatchOnce(ctx, survivor); err != nil {
		t.Fatalf("expired terminal claim was not recovered: %v", err)
	}
	if _, err := store.GetOrganizationBySlug(ctx, database.Pool, "acme"); !errors.Is(err, tenancy.ErrOrgNotFound) {
		t.Fatalf("organization after automatic retry: err=%v, want ErrOrgNotFound", err)
	}
	if _, err := store.GetTenantDeletion(ctx, database.Pool, org.ID); !errors.Is(err, tenancy.ErrDeletionNotFound) {
		t.Fatalf("deletion after automatic retry: err=%v, want ErrDeletionNotFound", err)
	}
	if metrics.delivered != 1 || metrics.outcomeLost != 0 {
		t.Fatalf("recovery metrics = delivered %d, outcome_lost %d; want 1/0", metrics.delivered, metrics.outcomeLost)
	}

	// Exercise the other terminal shape as well: even if an approval loader
	// still returns the request, the missing deletion row needs affirmative
	// completion evidence before becoming a no-op.
	loader.available = true
	result, err := survivor.Replay(ctx, audit.ReplayRequest{EventIDs: []int64{eventID}, Limit: 1})
	if err != nil || result.Requeued != 1 {
		t.Fatalf("terminal trigger replay = %+v, %v", result, err)
	}
	if err := outboxtest.DispatchOnce(ctx, survivor); err != nil {
		t.Fatalf("terminal trigger replay was not idempotent: %v", err)
	}
	if metrics.delivered != 2 || metrics.outcomeLost != 0 {
		t.Fatalf("terminal replay metrics = delivered %d, outcome_lost %d; want 2/0", metrics.delivered, metrics.outcomeLost)
	}
	var finalEvents int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox
		WHERE org_id=$1 AND event_type=$2`, org.ID, types.EventTenantDeleted).Scan(&finalEvents); err != nil {
		t.Fatal(err)
	}
	if finalEvents != 1 {
		t.Fatalf("tenant.deleted events = %d after terminal replay, want 1", finalEvents)
	}

	// Operator audit archival must not erase the affirmative terminal marker
	// used by replay. Once archived, the same approval can still complete as a
	// no-op and the terminal outbox history becomes eligible for normal pruning.
	if err := database.WithTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL audit.allow_delete='on'`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO audit_archive
			SELECT * FROM audit_events WHERE org_id=$1 AND action='tenant.deleted'`, org.ID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM audit_events WHERE org_id=$1 AND action='tenant.deleted'`, org.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	loader.available = false
	result, err = survivor.Replay(ctx, audit.ReplayRequest{EventIDs: []int64{eventID}, Limit: 1})
	if err != nil || result.Requeued != 1 {
		t.Fatalf("archived terminal trigger replay = %+v, %v", result, err)
	}
	if err := outboxtest.DispatchOnce(ctx, survivor); err != nil {
		t.Fatalf("archived terminal marker was not honored: %v", err)
	}
	if metrics.delivered != 3 {
		t.Fatalf("archived terminal replay metrics = delivered %d, want 3", metrics.delivered)
	}
	pruned, err := survivor.Prune(ctx, audit.RetentionPolicy{Before: time.Now().Add(time.Hour), Batch: 10})
	if err != nil {
		t.Fatal(err)
	}
	if pruned.Deleted != 2 {
		t.Fatalf("terminal approval/final-event prune = %+v, want two events", pruned)
	}
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE org_id=$1`, org.ID).Scan(&finalEvents); err != nil {
		t.Fatal(err)
	}
	if finalEvents != 0 {
		t.Fatalf("terminal outbox rows remaining = %d, want 0", finalEvents)
	}
	var archivedMarkers int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_archive WHERE org_id=$1 AND action='tenant.deleted'`, org.ID).Scan(&archivedMarkers); err != nil {
		t.Fatal(err)
	}
	if archivedMarkers != 1 {
		t.Fatalf("operator-owned archived marker count = %d, want 1", archivedMarkers)
	}
}

func TestTenantDeletionMissingNonterminalStateDoesNotComplete(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	store := tenancy.NewStore()
	auditStore := audit.NewStore()
	svc := tenancy.NewService(database, idp, store, auditStore).WithDeletionApprovalGate(&fakeGate{})
	deleter := tenancy.NewSemanticDeleter(database, idp, store, auditStore, &recordingProjection{}, nil, slog.Default())
	svc.WithDeleter(deleter)
	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme Corp")
	if err != nil {
		t.Fatal(err)
	}
	approvalID, err := svc.DeleteTenant(ctx, "user-1", "acme", false, "")
	if err != nil {
		t.Fatal(err)
	}
	// Simulate corrupt/incomplete state: the approval exists, but the deletion
	// state is missing before any terminal deletion has occurred.
	if _, err := database.Pool.Exec(ctx, `DELETE FROM tenant_deletions WHERE org_id=$1`, org.ID); err != nil {
		t.Fatal(err)
	}
	spec, _ := json.Marshal(map[string]string{"orgId": org.ID, "slug": "acme"})
	loader := &removableApprovalLoader{available: true, req: &types.ApprovalRequest{
		ID: approvalID, OrgID: org.ID, Action: types.ApprovalActionTenantDecommission, Spec: spec,
	}}
	payload, _ := json.Marshal(types.ApprovalPayload{
		OrgID: org.ID, ApprovalID: approvalID, State: types.ApprovalStateApproved,
	})
	var eventID int64
	if err := database.Pool.QueryRow(ctx, `INSERT INTO outbox(org_id,event_type,payload)
		VALUES($1,$2,$3) RETURNING id`, org.ID, types.EventApprovalDecided, payload).Scan(&eventID); err != nil {
		t.Fatal(err)
	}
	metrics := &deletionWorkerMetrics{}
	dispatcher := outboxtest.DispatcherWithOptions(t, database, time.Millisecond,
		[]audit.NamedHandler{audit.Named("tenant-deletion-resume", tenancy.NewDeletionResumeHandler(svc, deleter, loader, slog.Default()))},
		audit.WithJitterSource(func() float64 { return 0 }), audit.WithWorkerMetrics(metrics))
	if err := outboxtest.DispatchOnce(ctx, dispatcher); err != nil {
		t.Fatal(err)
	}
	if metrics.retries != 1 || metrics.delivered != 0 || metrics.outcomeLost != 0 {
		t.Fatalf("missing-state metrics = retries %d delivered %d outcome_lost %d; want 1/0/0", metrics.retries, metrics.delivered, metrics.outcomeLost)
	}
	if restored, err := store.GetOrganizationBySlug(ctx, database.Pool, "acme"); err != nil || restored.Status != types.OrgStatusDeleting {
		t.Fatalf("organization after missing-state rejection = %+v, %v; want retained deleting row", restored, err)
	}
	var terminalEvents int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox
		WHERE org_id=$1 AND event_type=$2`, org.ID, types.EventTenantDeleted).Scan(&terminalEvents); err != nil {
		t.Fatal(err)
	}
	if terminalEvents != 0 {
		t.Fatalf("missing nonterminal state produced %d terminal events", terminalEvents)
	}
	var status string
	if err := database.Pool.QueryRow(ctx, `SELECT status FROM outbox_deliveries
		WHERE outbox_event_id=$1 AND handler_name='tenant-deletion-resume'`, eventID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "retry" {
		t.Fatalf("missing-state delivery status = %s, want retry", status)
	}
}
