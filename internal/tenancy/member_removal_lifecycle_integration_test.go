//go:build integration

package tenancy_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/tenancy"
)

func TestRemoveLastOrganizationAdminIsRejectedBeforeKeycloak(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	svc := tenancy.NewService(database, idp, tenancy.NewStore(), audit.NewStore())
	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RemoveOrgMember(ctx, "user-1", "acme", "user-1"); !errors.Is(err, iam.ErrLastEffectiveAdmin) {
		t.Fatalf("RemoveOrgMember last admin error = %v, want iam.ErrLastEffectiveAdmin", err)
	}
	if !slices.Contains(idp.orgMembers[org.KeycloakOrgID], "user-1") {
		t.Fatal("last admin was removed from Keycloak before the lifecycle conflict")
	}
	for _, path := range []string{"tenant-acme/org-admins", "tenant-acme/platform-team"} {
		if !slices.Contains(idp.grpMembers[path], "user-1") {
			t.Errorf("last admin was removed from Keycloak group %s", path)
		}
	}
	var active, teams int
	if err := database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM organization_members WHERE org_id=$1 AND user_id='user-1' AND removed_at IS NULL),
		(SELECT count(*) FROM team_memberships WHERE org_id=$1 AND user_id='user-1')`, org.ID).Scan(&active, &teams); err != nil {
		t.Fatal(err)
	}
	if active != 1 || teams != 2 {
		t.Fatalf("last-admin desired state changed: active=%d teams=%d", active, teams)
	}
}

func TestRemoveLastAdminTeamMemberIsRejectedBeforeKeycloak(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	svc := tenancy.NewService(database, idp, tenancy.NewStore(), audit.NewStore())
	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RemoveMember(ctx, "user-1", "acme", "org-admins", "user-1"); !errors.Is(err, iam.ErrLastEffectiveAdmin) {
		t.Fatalf("RemoveMember last admin error = %v, want iam.ErrLastEffectiveAdmin", err)
	}
	if !slices.Contains(idp.grpMembers["tenant-acme/org-admins"], "user-1") {
		t.Fatal("last admin team membership was removed from Keycloak")
	}
	var teams, legacy int
	if err := database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM team_memberships WHERE org_id=$1 AND user_id='user-1'),
		(SELECT count(*) FROM memberships WHERE org_id=$1 AND user_id='user-1')`, org.ID).Scan(&teams, &legacy); err != nil {
		t.Fatal(err)
	}
	if teams != 2 || legacy != 0 {
		t.Fatalf("last team admin desired state changed: teams=%d legacy=%d", teams, legacy)
	}
}

func TestRemoveTeamMembershipPreservesSameUsersOtherAdminTeam(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	idp.users["user-1"] = true
	svc := tenancy.NewService(database, idp, tenancy.NewStore(), audit.NewStore())
	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	backup, err := svc.CreateTeam(ctx, "user-1", "acme", "backup-admins", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.InviteMember(ctx, "user-1", "acme", "user-1", []string{backup.Name}); err != nil {
		t.Fatal(err)
	}
	binding := iam.RoleBinding{
		DocumentMeta: iam.DocumentMeta{OrgID: org.ID, Name: "backup-admins"},
		RoleRef:      "admin",
		Subjects:     []iam.Subject{{Kind: iam.SubjectTeam, Name: backup.Name}},
	}
	if _, err := iam.NewStore(database).ApplyBundle(ctx, iam.Bundle{RoleBindings: []iam.RoleBinding{binding}}, iam.ApplyOptions{ExpectedRevision: 1, Actor: "user-1"}); err != nil {
		t.Fatal(err)
	}
	if err := svc.RemoveMember(ctx, "user-1", "acme", "org-admins", "user-1"); err != nil {
		t.Fatalf("RemoveMember with another admin team for the same user: %v", err)
	}
	var orgAdmins, backupAdmins int
	if err := database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM team_memberships tm JOIN teams t ON t.org_id=tm.org_id AND t.id=tm.team_id
		 WHERE tm.org_id=$1 AND tm.user_id='user-1' AND t.name='org-admins'),
		(SELECT count(*) FROM team_memberships WHERE org_id=$1 AND team_id=$2 AND user_id='user-1')`, org.ID, backup.ID).
		Scan(&orgAdmins, &backupAdmins); err != nil {
		t.Fatal(err)
	}
	if orgAdmins != 0 || backupAdmins != 1 {
		t.Fatalf("membership after removal = org-admins:%d backup-admins:%d, want 0/1", orgAdmins, backupAdmins)
	}
}

func TestConcurrentLastAdminTeamRemovalsHaveOneLoserBeforeKeycloak(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	idp.users["user-2"] = true
	svc := tenancy.NewService(database, idp, tenancy.NewStore(), audit.NewStore())
	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.InviteMember(ctx, "user-1", "acme", "user-2", []string{"org-admins"}); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for _, userID := range []string{"user-1", "user-2"} {
		wg.Add(1)
		go func(userID string) {
			defer wg.Done()
			<-start
			results <- svc.RemoveMember(ctx, "user-1", "acme", "org-admins", userID)
		}(userID)
	}
	close(start)
	wg.Wait()
	close(results)
	var succeeded, conflicted int
	for err := range results {
		if err == nil {
			succeeded++
		} else if errors.Is(err, iam.ErrLastEffectiveAdmin) {
			conflicted++
		} else {
			t.Fatalf("unexpected race error: %v", err)
		}
	}
	if succeeded != 1 || conflicted != 1 {
		t.Fatalf("last-admin race outcomes = success:%d conflict:%d", succeeded, conflicted)
	}
	var remaining int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM team_memberships tm
		JOIN teams t ON t.org_id=tm.org_id AND t.id=tm.team_id
		WHERE tm.org_id=$1 AND t.name='org-admins'`, org.ID).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 1 {
		t.Fatalf("org-admins rows after race = %d, want exactly one", remaining)
	}
	if len(idp.grpMembers["tenant-acme/org-admins"]) != 1 {
		t.Fatalf("Keycloak org-admins after race = %v, want exactly one", idp.grpMembers["tenant-acme/org-admins"])
	}
}

func TestRemoveOrganizationMemberDeactivatesDirectBindingsWithoutRejoinRestore(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	idp.users["user-2"] = true
	svc := tenancy.NewService(database, idp, tenancy.NewStore(), audit.NewStore())
	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.AddMember(ctx, "user-1", "acme", "viewers", "user-2"); err != nil {
		t.Fatal(err)
	}
	iamStore := iam.NewStore(database)
	binding := iam.RoleBinding{
		DocumentMeta: iam.DocumentMeta{OrgID: org.ID, Name: "user-2-viewer"},
		RoleRef:      "viewer",
		Subjects:     []iam.Subject{{Kind: iam.SubjectUser, Name: "user-2"}},
	}
	if _, err := iamStore.ApplyBundle(ctx, iam.Bundle{RoleBindings: []iam.RoleBinding{binding}}, iam.ApplyOptions{ExpectedRevision: 1, Actor: "user-1"}); err != nil {
		t.Fatal(err)
	}
	if err := svc.RemoveOrgMember(ctx, "user-1", "acme", "user-2"); err != nil {
		t.Fatal(err)
	}
	var active, teams, legacy, bindingActive int
	if err := database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM organization_members WHERE org_id=$1 AND user_id='user-2' AND removed_at IS NULL),
		(SELECT count(*) FROM team_memberships WHERE org_id=$1 AND user_id='user-2'),
		(SELECT count(*) FROM memberships WHERE org_id=$1 AND user_id='user-2'),
		(SELECT count(*) FROM iam_role_bindings WHERE org_id=$1 AND name='user-2-viewer' AND active)`, org.ID).
		Scan(&active, &teams, &legacy, &bindingActive); err != nil {
		t.Fatal(err)
	}
	if active != 0 || teams != 0 || legacy != 0 || bindingActive != 0 {
		t.Fatalf("after removal = active:%d teams:%d legacy:%d bindingActive:%d", active, teams, legacy, bindingActive)
	}

	if err := svc.AddMember(ctx, "user-1", "acme", "viewers", "user-2"); err != nil {
		t.Fatal(err)
	}
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM iam_role_bindings WHERE org_id=$1 AND name='user-2-viewer' AND active`, org.ID).Scan(&bindingActive); err != nil {
		t.Fatal(err)
	}
	if bindingActive != 0 {
		t.Fatal("rejoin automatically reactivated the direct-user RoleBinding")
	}
	lifecycle, err := iam.NewLifecycle(database, audit.NewStore())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lifecycle.RestoreDirectUserRoleBinding(ctx, org.ID, "user-2-viewer", "user-2", "user-1"); err != nil {
		t.Fatal(err)
	}
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM iam_role_bindings WHERE org_id=$1 AND name='user-2-viewer' AND active`, org.ID).Scan(&bindingActive); err != nil {
		t.Fatal(err)
	}
	if bindingActive != 1 {
		t.Fatal("explicit restore did not reactivate the direct-user RoleBinding")
	}
	var lifecycleEvents int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE org_id=$1 AND event_type=$2`, org.ID, iam.EventOrganizationMemberRemoved).Scan(&lifecycleEvents); err != nil {
		t.Fatal(err)
	}
	if lifecycleEvents != 1 {
		t.Fatalf("organization member lifecycle events = %d, want 1", lifecycleEvents)
	}
}
