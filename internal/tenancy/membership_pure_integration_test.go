//go:build integration

package tenancy_test

import (
	"context"
	"testing"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/types"
)

func TestPureMembershipProjectionForCreatorAndInvitation(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	idp.users["user-2"] = true
	svc := tenancy.NewService(database, idp, tenancy.NewStore(), audit.NewStore())
	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}

	assertMembershipCounts := func(userID string, wantOrganizations, wantTeams, wantLegacy int) {
		t.Helper()
		var organizations, teams, legacy int
		if err := database.Pool.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM organization_members WHERE org_id=$1 AND user_id=$2 AND removed_at IS NULL),
			(SELECT count(*) FROM team_memberships WHERE org_id=$1 AND user_id=$2),
			(SELECT count(*) FROM memberships WHERE org_id=$1 AND user_id=$2)`, org.ID, userID).
			Scan(&organizations, &teams, &legacy); err != nil {
			t.Fatal(err)
		}
		if organizations != wantOrganizations || teams != wantTeams || legacy != wantLegacy {
			t.Fatalf("membership counts for %s = org:%d team:%d legacy:%d, want %d/%d/%d", userID, organizations, teams, legacy, wantOrganizations, wantTeams, wantLegacy)
		}
	}

	assertMembershipCounts("user-1", 1, 2, 0)
	if err := svc.AddMember(ctx, "user-1", "acme", "developers", "user-2"); err != nil {
		t.Fatal(err)
	}
	assertMembershipCounts("user-2", 1, 1, 0)
	assertMembershipCounts("user-1", 1, 2, 0)

	allowed, err := tenancy.NewStore().HasPermission(ctx, database.Pool, org.ID, "user-2", "deployments.create")
	if err != nil || !allowed {
		t.Fatalf("V1 permission read from pure membership = %v, %v; want allow", allowed, err)
	}
	roles, err := svc.ListMemberRoleNames(ctx, org.ID, "user-2")
	if err != nil || len(roles) != 1 || roles[0] != "editor" {
		t.Fatalf("V1 role names from pure membership = %v, %v; want [editor]", roles, err)
	}
}

func TestInviteMemberAddsOptionalTeamsWithoutReplacement(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	idp.users["user-2"] = true
	svc := tenancy.NewService(database, idp, tenancy.NewStore(), audit.NewStore())
	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.InviteMember(ctx, "user-1", "acme", "user-2", []string{"developers", "viewers"}); err != nil {
		t.Fatal(err)
	}
	assert := func(wantTeams int) {
		t.Helper()
		var active, teams, legacy int
		if err := database.Pool.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM organization_members WHERE org_id=$1 AND user_id='user-2' AND removed_at IS NULL),
			(SELECT count(*) FROM team_memberships WHERE org_id=$1 AND user_id='user-2'),
			(SELECT count(*) FROM memberships WHERE org_id=$1 AND user_id='user-2')`, org.ID).Scan(&active, &teams, &legacy); err != nil {
			t.Fatal(err)
		}
		if active != 1 || teams != wantTeams || legacy != 0 {
			t.Fatalf("invite counts = active:%d teams:%d legacy:%d, want 1/%d/0", active, teams, legacy, wantTeams)
		}
	}
	assert(2)
	if err := svc.InviteMember(ctx, "user-1", "acme", "user-2", []string{"viewers"}); err != nil {
		t.Fatal(err)
	}
	assert(2)
	var roleIDs int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE org_id=$1 AND event_type IN ('membership.added','membership.removed') AND payload ? 'roleId'`, org.ID).Scan(&roleIDs); err != nil {
		t.Fatal(err)
	}
	if roleIDs != 0 {
		t.Fatalf("membership events contain legacy roleId in %d rows", roleIDs)
	}
}

func TestSyncTeamMembersUsesCanonicalTeamScopeAndPureProjection(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	svc := tenancy.NewService(database, newFakeIdP(), tenancy.NewStore(), audit.NewStore())
	org, teams, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := svc.CreateTenant(ctx, "user-1", "other", "Other")
	if err != nil {
		t.Fatal(err)
	}
	var developers types.Team
	for _, team := range teams {
		if team.Name == tenancy.DevelopersTeamName {
			developers = team
		}
	}
	ref := authz.TeamGroupRef{TeamID: developers.ID, OrgID: other.ID, RoleID: developers.RoleID, GroupPath: developers.KeycloakGroupPath}
	if err := svc.SyncTeamMembers(ctx, ref, []*types.User{{ID: "user-2", Email: "user-2@example.com"}}); err == nil {
		t.Fatal("cross-organization raw team reference was accepted")
	}

	ref.OrgID = org.ID
	if err := svc.SyncTeamMembers(ctx, ref, []*types.User{{ID: "user-2", Email: "user-2@example.com"}}); err != nil {
		t.Fatal(err)
	}
	var active, teamRows, legacy int
	if err := database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM organization_members WHERE org_id=$1 AND user_id='user-2' AND removed_at IS NULL),
		(SELECT count(*) FROM team_memberships WHERE org_id=$1 AND team_id=$2 AND user_id='user-2'),
		(SELECT count(*) FROM memberships WHERE org_id=$1 AND user_id='user-2')`, org.ID, developers.ID).
		Scan(&active, &teamRows, &legacy); err != nil {
		t.Fatal(err)
	}
	if active != 1 || teamRows != 1 || legacy != 0 {
		t.Fatalf("after sync = active:%d team:%d legacy:%d, want 1/1/0", active, teamRows, legacy)
	}

	if err := svc.SyncTeamMembers(ctx, ref, nil); err != nil {
		t.Fatal(err)
	}
	if err := database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM organization_members WHERE org_id=$1 AND user_id='user-2' AND removed_at IS NULL),
		(SELECT count(*) FROM team_memberships WHERE org_id=$1 AND team_id=$2 AND user_id='user-2')`, org.ID, developers.ID).
		Scan(&active, &teamRows); err != nil {
		t.Fatal(err)
	}
	if active != 1 || teamRows != 0 {
		t.Fatalf("after stale team convergence = active:%d team:%d, want 1/0", active, teamRows)
	}
}
