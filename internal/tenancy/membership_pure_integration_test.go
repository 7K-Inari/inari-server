//go:build integration

package tenancy_test

import (
	"context"
	"testing"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/tenancy"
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
}
