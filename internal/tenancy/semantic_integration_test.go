//go:build integration

package tenancy_test

import (
	"context"
	"sort"
	"testing"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/tenancy"
)

func TestSemanticOrganizationCandidatesPaginateAndTrackMembershipLifecycle(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	svc := tenancy.NewService(database, newFakeIdP(), tenancy.NewStore(), audit.NewStore())
	orgs := []string{"acme", "other", "third"}
	orgIDs := map[string]string{}
	for _, slug := range orgs {
		org, _, err := svc.CreateTenant(ctx, "user-1", slug, slug)
		if err != nil {
			t.Fatal(err)
		}
		orgIDs[slug] = org.ID
	}
	store := tenancy.NewStore()
	listAll := func(userID string) []string {
		t.Helper()
		after := ""
		var got []string
		for {
			page, err := store.ListActiveOrganizationCandidates(ctx, database.Pool, userID, after, 1)
			if err != nil {
				t.Fatal(err)
			}
			for _, org := range page.Organizations {
				got = append(got, org.ID)
			}
			if page.NextAfter == "" {
				return got
			}
			after = page.NextAfter
		}
	}
	want := []string{orgIDs["acme"], orgIDs["other"], orgIDs["third"]}
	sort.Strings(want)
	if got := listAll("user-1"); !equalStrings(got, want) {
		t.Fatalf("candidates = %v, want %v", got, want)
	}
	if got := listAll("user-2"); len(got) != 0 {
		t.Fatalf("inactive user candidates = %v, want none", got)
	}
	removed, err := store.RemoveOrganizationMember(ctx, database.Pool, orgIDs["other"], "user-1")
	if err != nil || !removed {
		t.Fatalf("remove organization member = %t, %v", removed, err)
	}
	want = []string{orgIDs["acme"], orgIDs["third"]}
	sort.Strings(want)
	if got := listAll("user-1"); !equalStrings(got, want) {
		t.Fatalf("after removal candidates = %v, want %v", got, want)
	}
	rejoined, err := store.UpsertOrganizationMember(ctx, database.Pool, orgIDs["other"], "user-1")
	if err != nil || !rejoined {
		t.Fatalf("rejoin organization member = %t, %v", rejoined, err)
	}
	want = []string{orgIDs["acme"], orgIDs["other"], orgIDs["third"]}
	sort.Strings(want)
	if got := listAll("user-1"); !equalStrings(got, want) {
		t.Fatalf("after rejoin candidates = %v, want %v", got, want)
	}
	for _, limit := range []int{0, 101} {
		if _, err := store.ListActiveOrganizationCandidates(ctx, database.Pool, "user-1", "", limit); err == nil {
			t.Errorf("limit %d accepted", limit)
		}
	}
}

func TestEnsurePureTeamIsIdempotentAndDoesNotMutateIAMBindings(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	svc := tenancy.NewService(database, newFakeIdP(), tenancy.NewStore(), audit.NewStore())
	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	countBindings := func() int {
		t.Helper()
		var count int
		if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM iam_role_bindings WHERE org_id=$1`, org.ID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	before := countBindings()
	first, err := svc.EnsurePureTeam(ctx, "user-1", "acme", "component-maintainers")
	if err != nil {
		t.Fatal(err)
	}
	second, err := svc.EnsurePureTeam(ctx, "user-1", "acme", "component-maintainers")
	if err != nil {
		t.Fatal(err)
	}
	if first.ID != second.ID || first.ID == "" {
		t.Errorf("EnsurePureTeam IDs = %q and %q", first.ID, second.ID)
	}
	if after := countBindings(); after != before {
		t.Errorf("RoleBinding count changed from %d to %d", before, after)
	}
}

func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}
