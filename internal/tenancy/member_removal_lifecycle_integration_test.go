//go:build integration

package tenancy_test

import (
	"context"
	"errors"
	"slices"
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
