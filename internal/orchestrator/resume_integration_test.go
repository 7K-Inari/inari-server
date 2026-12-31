//go:build integration

package orchestrator_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/approvals"
	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/catalog"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/inventory"
	"github.com/7K-Inari/inari-server/internal/orchestrator"
	"github.com/7K-Inari/inari-server/internal/orchestrator/gitprovider"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/outboxtest"
	testutilSemantic "github.com/7K-Inari/inari-server/internal/testutil/semantic"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/7K-Inari/inari-server/internal/types"
)

// itPolicyChecker always returns the configured pre-flight decision.
type itPolicyChecker struct{ decision *types.PolicyDecision }

func (p itPolicyChecker) PreFlight(context.Context, orchestrator.PolicyInput) (*types.PolicyDecision, error) {
	return p.decision, nil
}
func (p itPolicyChecker) RenderCheck(context.Context, string, ...[]byte) (*types.PolicyDecision, error) {
	return &types.PolicyDecision{Allow: true}, nil
}

// itServerM3 is itServer plus the approval-resume dispatcher and an optional
// policy checker. Returns the services the M3 flows need to drive directly.
func itServerM3(t *testing.T, checker orchestrator.PolicyChecker) (*httptest.Server, *db.DB, *gitprovider.Fake, *itQueue, *approvals.Service, *audit.Worker, audit.NamedHandler) {
	t.Helper()
	return itServerM3Targets(t, checker, &stubTargetResolver{})
}

func itServerM3Targets(t *testing.T, checker orchestrator.PolicyChecker, targets orchestrator.ResourceTargetResolver, resumeAuthz ...authz.Authorizer) (*httptest.Server, *db.DB, *gitprovider.Fake, *itQueue, *approvals.Service, *audit.Worker, audit.NamedHandler) {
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
	seed := `
		INSERT INTO organizations (id, slug, display_name, keycloak_org_id) VALUES ('org:1','acme','Acme','kc-1');
		INSERT INTO users (id, email) VALUES ('user-1','a@x.io'), ('user-2','b@x.io');
		INSERT INTO roles (org_id, name, display_name, builtin, permissions) VALUES
		  ('org:1','editor','Developer',true,'["tenant.read","catalog.manage","deployments.create","extensions.invoke","approvals.manage"]'),
		  ('org:1','operator','Platform Engineer',true,'["tenant.read","tenant.members.manage","clusters.register","cloudaccounts.manage","zones.manage","fleet.manage","policies.manage","secretstores.manage","extensions.manage","extensions.invoke","catalog.manage","deployments.create","approvals.manage"]');
		INSERT INTO teams (org_id,name,role_id,keycloak_group_path)
		  SELECT 'org:1','editors',id,'tenant-acme/editors' FROM roles WHERE org_id='org:1' AND name='editor';
		INSERT INTO teams (org_id,name,role_id,keycloak_group_path)
		  SELECT 'org:1','operators',id,'tenant-acme/operators' FROM roles WHERE org_id='org:1' AND name='operator';
		INSERT INTO organization_members (org_id,user_id) VALUES ('org:1','user-1'),('org:1','user-2');
		INSERT INTO team_memberships (org_id,team_id,user_id)
		  SELECT 'org:1',id,'user-1' FROM teams WHERE org_id='org:1' AND name='editors';
		INSERT INTO team_memberships (org_id,team_id,user_id)
		  SELECT 'org:1',id,'user-2' FROM teams WHERE org_id='org:1' AND name='operators';
		INSERT INTO clusters (id, org_id, name, state) VALUES ('cluster-1','org:1','kind-dev','active');
		INSERT INTO tenant_git_repos (id, org_id, name, repo, scope, commit_policy, base_branch, is_default)
		  VALUES ('baseline-1','org:1','baseline','inari-dev/acme-inari-state','platform','direct','main',true);`
	if _, err := database.Pool.Exec(ctx, seed); err != nil {
		t.Fatal(err)
	}

	auditStore := audit.NewStore()
	catalogSvc := catalog.NewService(database, catalog.NewStore(), nil, auditStore,
		&catalog.FixturePuller{Root: "../catalog/testdata/oci"})
	if _, err := catalogSvc.Sync(ctx); err != nil {
		t.Fatalf("catalog sync: %v", err)
	}
	approvalsSvc, err := approvals.NewSemanticService(approvals.NewService(database, approvals.NewStore(database), auditStore, catalogSvc), testutilSemantic.StaticSemanticAuthorizer{Allow: true})
	if err != nil {
		t.Fatal(err)
	}
	invStore := inventory.NewStore()
	inventorySvc := inventory.NewService(database, invStore, auditStore, catalogSvc)
	fake := gitprovider.NewFake()
	if _, err := fake.EnsureRepo(ctx, "inari-dev/acme-inari-state"); err != nil {
		t.Fatal(err)
	}
	git := gitprovider.StaticResolver{P: fake}
	queue := &itQueue{}
	repoResolver := gitprovider.NewRepoResolver(repoStoreAdapter{invStore, database}, git)
	orchSvc := orchestrator.NewService(database, invStore, catalogSvc, itClusters{},
		approvalsSvc, queue, git, auditStore).WithResourceTargets(targets).WithRepoResolver(repoResolver)
	resumePermissions := authz.Authorizer(itAuthorizer{allow: true})
	if len(resumeAuthz) > 0 {
		resumePermissions = resumeAuthz[0]
	}
	orchSvc = orchSvc.WithOrgPermissions(resumePermissions)
	if checker != nil {
		orchSvc = orchSvc.WithPolicyChecker(checker)
	}
	resumeHandler := audit.Named("orchestrator-resume", orchestrator.NewResumeHandler(orchSvc, approvalsSvc, slog.Default()))
	dispatcher := outboxtest.Dispatcher(t, database, time.Millisecond, resumeHandler)

	router, api := httpserver.NewRouter(slog.Default(), itValidator{}, database)
	catalog.NewHandler(catalogSvc, itTenants{"acme": {ID: "org:1", Slug: "acme"}}, itAuthorizer{allow: true}).RegisterRoutes(api)
	approvals.NewHandler(approvalsSvc, itTenants{"acme": {ID: "org:1", Slug: "acme"}}, itAuthorizer{allow: true}).RegisterRoutes(api)
	inventory.NewHandler(inventorySvc, itTenants{"acme": {ID: "org:1", Slug: "acme"}}, itAuthorizer{allow: true}).RegisterRoutes(api)
	orchestrator.NewHandler(orchSvc, itTenants{"acme": {ID: "org:1", Slug: "acme"}}, itAuthorizer{allow: true}).RegisterRoutes(api)
	return httptest.NewServer(router), database, fake, queue, approvalsSvc, dispatcher, resumeHandler
}

// TestApprovalGateResume is the M3 acceptance path: the approval gate blocks
// the deploy (pending_approval), approval releases it automatically — the
// instance materializes via the outbox-driven resume, and the audit record
// carries both the system actor and the impersonated virtual user (§5.4).
func TestApprovalGateResume(t *testing.T) {
	srv, database, git, queue, _, dispatcher, resumeHandler := itServerM3(t, nil)
	defer srv.Close()
	ctx := context.Background()

	if _, err := database.Pool.Exec(ctx,
		`UPDATE catalog_items SET approval_policy = 'peer' WHERE id = 'core/web-service'`); err != nil {
		t.Fatal(err)
	}

	code, body := itReq(t, srv, "POST", "/api/v1/tenants/acme/deploys", "good",
		`{"itemId":"core/web-service","version":"0.1.0","clusterId":"cluster-1","name":"web","namespace":"apps","spec":{"hostname":"app.example.com"}}`)
	if code != http.StatusOK {
		t.Fatalf("deploy: %d %s", code, body)
	}
	var out struct {
		Deploy orchestrator.DeployResult `json:"deploy"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	if out.Deploy.Status != "pending_approval" {
		t.Fatalf("expected pending_approval, got %+v", out.Deploy)
	}
	if len(queue.cmds) != 0 {
		t.Fatalf("no agent command expected before approval, got %d", len(queue.cmds))
	}

	// The gate stored the full deploy context for resume.
	var name, ns string
	if err := database.Pool.QueryRow(ctx,
		`SELECT name, namespace FROM approval_requests WHERE id = $1`, out.Deploy.ApprovalID).Scan(&name, &ns); err != nil {
		t.Fatal(err)
	}
	if name != "web" || ns != "apps" {
		t.Errorf("stored resume context = %q/%q, want web/apps", name, ns)
	}

	// Peer approves → outbox event → resume.
	code, body = itReq(t, srv, "POST", "/api/v1/tenants/acme/approvals/"+out.Deploy.ApprovalID+"/decide", "peer", `{"approve":true}`)
	if code != http.StatusOK {
		t.Fatalf("approve: %d %s", code, body)
	}
	if _, err := outboxtest.CrashBeforeOutcome(ctx, database, resumeHandler); err != nil {
		t.Fatalf("crash after deploy side effect: %v", err)
	}
	if err := outboxtest.DispatchOnce(ctx, dispatcher); err != nil {
		t.Fatalf("redelivery after crash: %v", err)
	}
	if _, err := dispatcher.ReplayAll(ctx, nil, 20); err != nil {
		t.Fatal(err)
	}
	if err := outboxtest.DispatchOnce(ctx, dispatcher); err != nil {
		t.Fatalf("explicit replay: %v", err)
	}

	// The deploy materialized without the caller re-issuing it. Repeated
	// handler calls carry one stable command key, which the durable queue dedupes.
	commandKeys := map[string]bool{}
	for _, cmd := range queue.cmds {
		commandKeys[cmd.ID+"\x00"+string(cmd.Payload)] = true
	}
	if len(queue.cmds) == 0 || len(commandKeys) != 1 {
		t.Fatalf("queued commands after resume = %+v, want one unique durable key", queue.cmds)
	}
	files := git.Files("inari-dev/acme-inari-state", "main")
	if _, ok := files["clusters/cluster-1/core/web-service/web/instance.yaml"]; !ok {
		t.Fatalf("resumed deploy not committed: %v", keysOf(files))
	}

	// Double audit: real actor = system automation, impersonator = tenant
	// virtual user (§5.4).
	var actor, impersonator string
	err := database.Pool.QueryRow(ctx,
		`SELECT actor, COALESCE(impersonator,'') FROM audit_events
		 WHERE action = 'deploy.requested' AND object_id = 'web'`).Scan(&actor, &impersonator)
	if err != nil {
		t.Fatalf("audit lookup: %v", err)
	}
	if actor != "system:approvals" || impersonator != "user:tenant-1-automation" {
		t.Errorf("double audit = %q/%q, want system:approvals / user:tenant-1-automation", actor, impersonator)
	}
}

// TestApprovalCancelAndExpiry covers requester cancel, non-requester cancel
// rejection, and the expiry sweep.
func TestApprovalCancelAndExpiry(t *testing.T) {
	srv, database, _, _, approvalsSvc, _, _ := itServerM3(t, nil)
	defer srv.Close()
	ctx := context.Background()
	if _, err := database.Pool.Exec(ctx,
		`UPDATE catalog_items SET approval_policy = 'peer' WHERE id = 'core/web-service'`); err != nil {
		t.Fatal(err)
	}

	gateDeploy := func(t *testing.T, name string) string {
		t.Helper()
		code, body := itReq(t, srv, "POST", "/api/v1/tenants/acme/deploys", "good",
			`{"itemId":"core/web-service","version":"0.1.0","clusterId":"cluster-1","name":"`+name+`","spec":{"hostname":"x.example.com"}}`)
		if code != http.StatusOK {
			t.Fatalf("deploy: %d %s", code, body)
		}
		var out struct {
			Deploy orchestrator.DeployResult `json:"deploy"`
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(err)
		}
		return out.Deploy.ApprovalID
	}

	// Non-requester cannot cancel.
	id1 := gateDeploy(t, "web-cancel")
	if code, _ := itReq(t, srv, "POST", "/api/v1/tenants/acme/approvals/"+id1+"/cancel", "peer", ""); code != http.StatusForbidden {
		t.Errorf("peer cancel: got %d, want 403", code)
	}
	// Requester cancels; a later decision is a conflict.
	if code, body := itReq(t, srv, "POST", "/api/v1/tenants/acme/approvals/"+id1+"/cancel", "good", ""); code != http.StatusOK {
		t.Fatalf("requester cancel: %d %s", code, body)
	}
	if code, _ := itReq(t, srv, "POST", "/api/v1/tenants/acme/approvals/"+id1+"/decide", "peer", `{"approve":true}`); code != http.StatusConflict {
		t.Errorf("decide after cancel: got %d, want 409", code)
	}

	// Expiry: a request with a past expiry is swept to expired.
	approvalsSvc.WithTTL(-time.Hour)
	id2 := gateDeploy(t, "web-expire")
	n, err := approvalsSvc.ExpireSweep(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("expired = %d, want 1", n)
	}
	var state string
	if err := database.Pool.QueryRow(ctx, `SELECT state FROM approval_requests WHERE id = $1`, id2).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != types.ApprovalStateExpired {
		t.Errorf("state = %q, want expired", state)
	}
	approvalsSvc.WithTTL(approvals.DefaultTTL)
}

// TestPolicyPreFlightBlocks is the M3 acceptance path: a policy-violating
// deploy is blocked with reason + remediation (422), before any git write.
func TestPolicyPreFlightBlocks(t *testing.T) {
	checker := itPolicyChecker{decision: &types.PolicyDecision{
		Allow: false,
		Violations: []types.PolicyViolation{{
			Rule: "disallowed-registry", Reason: "image not from approved registry",
			Remediation: "use registry.example.com",
		}},
	}}
	srv, _, git, queue, _, _, _ := itServerM3(t, checker)
	defer srv.Close()

	code, body := itReq(t, srv, "POST", "/api/v1/tenants/acme/deploys", "good",
		`{"itemId":"core/postgres-aws","clusterId":"cluster-1","name":"bad-db","spec":{"storageGB":50}}`)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("deploy: got %d, want 422 (%s)", code, body)
	}
	if !strings.Contains(body, "image not from approved registry") ||
		!strings.Contains(body, "use registry.example.com") {
		t.Errorf("422 body lacks reason + remediation: %s", body)
	}
	if len(git.Files("inari-dev/acme-inari-state", "main")) != 0 {
		t.Error("blocked deploy reached tenant git")
	}
	if len(queue.cmds) != 0 {
		t.Error("blocked deploy dispatched an agent command")
	}
}
