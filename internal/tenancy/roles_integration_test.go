//go:build integration

package tenancy_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/types"
)

func setupRolesTenant(t *testing.T) (context.Context, *db.DB, *tenancy.Service, *types.Organization) {
	t.Helper()
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	idp.users["user-1"] = true
	svc := tenancy.NewService(database, idp, tenancy.NewStore(), audit.NewStore())
	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme")
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	return ctx, database, svc, org
}

func TestCreateTenantSeedsBuiltinRoles(t *testing.T) {
	ctx, _, svc, org := setupRolesTenant(t)
	roles, err := svc.ListRoles(ctx, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(roles) != 4 {
		t.Fatalf("seeded roles = %d, want 4", len(roles))
	}
	byName := map[string]types.Role{}
	for _, r := range roles {
		byName[r.Name] = r
		if !r.Builtin {
			t.Errorf("seeded role %q not marked builtin", r.Name)
		}
	}
	if got := byName["admin"].Permissions; len(got) != len(authz.PermissionCatalog()) {
		t.Errorf("admin bundle = %d permissions, want %d", len(got), len(authz.PermissionCatalog()))
	}
	if got := byName["viewer"].Permissions; len(got) != 1 || got[0] != "tenant.read" {
		t.Errorf("viewer bundle = %v", got)
	}
	if !slices.Contains(byName["operator"].Permissions, "clusters.register") ||
		slices.Contains(byName["operator"].Permissions, "tenant.admin") {
		t.Errorf("operator bundle wrong: %v", byName["operator"].Permissions)
	}
	// Default teams are bound to their role FKs with joined names.
	teams, err := svc.ListTeams(ctx, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, tm := range teams {
		if tm.RoleID == "" || tm.RoleName == "" {
			t.Errorf("team %q missing role binding: %+v", tm.Name, tm)
		}
	}
}

// The legacy store mutation sequence (lock org, update role, check
// guardrail). Without per-org serialization both guardrail checks pass
// under READ COMMITTED and the tenant locks itself out (QA finding); with
// the organizations-row lock the second transaction blocks until the first
// commits and its guardrail check must fail.
func TestAdminGuardrailConcurrentStrip(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	idp.users["user-1"] = true
	svc := tenancy.NewService(database, idp, tenancy.NewStore(), audit.NewStore())
	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := svc.GetRole(ctx, "acme", "admin")
	if err != nil {
		t.Fatal(err)
	}
	store := tenancy.NewStore()
	admin2 := &types.Role{OrgID: org.ID, Name: "admin2", Permissions: []string{"tenant.admin", "tenant.read"}}
	if err := store.CreateRole(ctx, database.Pool, admin2); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateTeam(ctx, "user-1", "acme", "backup-admins", admin2.ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.InviteMember(ctx, "user-1", "acme", "user-1", []string{"backup-admins"}); err != nil {
		t.Fatal(err)
	}
	strip := func(perms []string) []string {
		out := slices.Clone(perms)
		return slices.DeleteFunc(out, func(p string) bool { return p == "tenant.admin" })
	}
	// TX1 (main goroutine): lock, strip admin, guardrail check, then pause
	// before commit so TX2 starts its lock attempt while TX1 is open.
	tx1, err := database.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx1.Rollback(ctx) }()
	if err := store.LockOrgForGuardrail(ctx, tx1, org.ID); err != nil {
		t.Fatal(err)
	}
	r1 := *admin
	r1.Permissions = strip(admin.Permissions)
	if _, err := store.UpdateRole(ctx, tx1, &r1); err != nil {
		t.Fatal(err)
	}
	ok1, err := store.AdminGuardrailHolds(ctx, tx1, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !ok1 {
		t.Fatal("tx1 guardrail should hold (admin2 still bears tenant.admin)")
	}

	// TX2 (goroutine): the same sequence. Its LockOrgForGuardrail must
	// block until TX1 commits, then its guardrail check must fail.
	tx2Guardrail := make(chan bool, 1)
	tx2Err := make(chan error, 1)
	tx2Started := make(chan struct{})
	go func() {
		tx2, err := database.Pool.Begin(ctx)
		if err != nil {
			tx2Err <- err
			return
		}
		defer func() { _ = tx2.Rollback(ctx) }()
		close(tx2Started)
		if err := store.LockOrgForGuardrail(ctx, tx2, org.ID); err != nil {
			tx2Err <- err
			return
		}
		r2 := *admin2
		r2.Permissions = strip(admin2.Permissions)
		if _, err := store.UpdateRole(ctx, tx2, &r2); err != nil {
			tx2Err <- err
			return
		}
		ok, err := store.AdminGuardrailHolds(ctx, tx2, org.ID)
		if err != nil {
			tx2Err <- err
			return
		}
		tx2Guardrail <- ok
	}()
	<-tx2Started
	// Give TX2 a moment to reach its (blocking) lock attempt, then commit
	// TX1 — releasing the org lock so TX2 can proceed.
	time.Sleep(200 * time.Millisecond)
	if err := tx1.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-tx2Err:
		t.Fatalf("tx2: %v", err)
	case ok2 := <-tx2Guardrail:
		if ok2 {
			t.Fatal("GUARDRAIL RACE: both transactions passed the guardrail check; tenant left with no tenant.admin team")
		}
	}
}

func TestHasPermissionAndRoleNames(t *testing.T) {
	ctx, database, svc, org := setupRolesTenant(t)
	// Creator holds admin + operator via the anchor teams.
	ok, err := tenancy.NewStore().HasPermission(ctx, database.Pool, org.ID, "user-1", "tenant.admin")
	if err != nil || !ok {
		t.Errorf("creator tenant.admin = %v, %v", ok, err)
	}
	ok, err = tenancy.NewStore().HasPermission(ctx, database.Pool, org.ID, "user-1", "clusters.register")
	if err != nil || !ok {
		t.Errorf("creator clusters.register = %v, %v", ok, err)
	}
	ok, err = tenancy.NewStore().HasPermission(ctx, database.Pool, org.ID, "ghost", "tenant.read")
	if err != nil || ok {
		t.Errorf("ghost tenant.read = %v, %v", ok, err)
	}
	names, err := svc.ListMemberRoleNames(ctx, org.ID, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(names, "admin") || !slices.Contains(names, "operator") {
		t.Errorf("creator role names = %v, want admin+operator", names)
	}
}
