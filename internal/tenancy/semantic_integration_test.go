//go:build integration

package tenancy_test

import (
	"context"
	"errors"
	"sort"
	"testing"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/iam"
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

type semanticLifecycleAuthorizer struct{}

func (semanticLifecycleAuthorizer) Check(context.Context, authz.CheckRequest) (bool, error) {
	return false, nil
}
func (semanticLifecycleAuthorizer) BatchCheck(context.Context, authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
	return nil, nil
}

func TestSemanticDeleteTeamSkipsOnlyLegacyAdminGuard(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	legacy := tenancy.NewService(database, newFakeIdP(), tenancy.NewStore(), audit.NewStore())
	org, _, err := legacy.CreateTenant(ctx, "user-1", "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	var revision int64
	if err := database.Pool.QueryRow(ctx, `SELECT revision FROM iam_policy_sets WHERE org_id=$1`, org.ID).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	resolver, err := iam.NewSQLResourceResolver(database.Pool, iam.DefaultResolverLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := iam.NewStore(database).ApplyBundle(ctx, iam.Bundle{RoleBindings: []iam.RoleBinding{{
		DocumentMeta: iam.DocumentMeta{OrgID: org.ID, Name: "qa-direct-admin"}, RoleRef: "admin", Subjects: []iam.Subject{{Kind: iam.SubjectUser, Name: "user-1"}},
	}}}, iam.ApplyOptions{ExpectedRevision: revision, Actor: "qa", Source: "semantic-delete-test", Resolver: resolver}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `DELETE FROM team_memberships WHERE org_id=$1 AND user_id='user-1'`, org.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.CreatePureTeam(ctx, "user-1", "acme", "semantic-delete"); err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.CreatePureTeam(ctx, "user-1", "acme", "legacy-delete"); err != nil {
		t.Fatal(err)
	}
	semantic, err := tenancy.NewSemanticService(legacy, semanticLifecycleAuthorizer{})
	if err != nil {
		t.Fatal(err)
	}
	if err := semantic.DeleteTeam(ctx, "user-1", "acme", "semantic-delete"); err != nil {
		t.Errorf("pure IAM team deletion rejected by legacy guard: %v", err)
	}
	if err := legacy.DeleteTeam(ctx, "user-1", "acme", "legacy-delete"); !errors.Is(err, tenancy.ErrAdminGuardrail) {
		t.Errorf("V1 team deletion error = %v, want ErrAdminGuardrail", err)
	}
}
