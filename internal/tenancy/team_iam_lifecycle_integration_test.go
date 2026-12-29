//go:build integration

package tenancy_test

import (
	"context"
	"errors"
	"testing"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/tenancy"
)

func TestTeamRetirementIgnoresDeactivatedGrantAndPreservesClusterHistory(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	svc := tenancy.NewService(database, newFakeIdP(), tenancy.NewStore(), audit.NewStore())
	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	team, err := svc.CreatePureTeam(ctx, "user-1", "acme", "temporary")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO clusters(id,org_id,name,state) VALUES ('cluster-a',$1,'cluster-a','active')`, org.ID); err != nil {
		t.Fatal(err)
	}
	iamStore := iam.NewStore(database)
	resolver, err := iam.NewSQLResourceResolver(database.Pool, iam.DefaultResolverLimits())
	if err != nil {
		t.Fatal(err)
	}
	resourcePolicy := iam.ResourcePolicy{
		DocumentMeta: iam.DocumentMeta{OrgID: org.ID, Name: "historical-cluster-policy"},
		Statements: []iam.ResourcePolicyStatement{{
			Sid: "Publish", Effect: iam.EffectAllow, Action: "catalog.items.publish",
			Resources: []string{iam.NewWholeTypeIRN(org.ID, "catalog_item")}, ClusterIDs: []string{"cluster-a"},
		}},
	}
	if _, err := iamStore.ApplyBundle(ctx, iam.Bundle{ResourcePolicies: []iam.ResourcePolicy{resourcePolicy}}, iam.ApplyOptions{ExpectedRevision: 1, Resolver: resolver}); err != nil {
		t.Fatal(err)
	}
	grant, err := iamStore.CreateClusterAccessGrant(ctx, org.ID, "cluster-a", team.Name, iam.ClusterAccessViewer, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := iamStore.ConfirmClusterAccessGrant(ctx, org.ID, grant.ID, 1, "user-1"); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteTeam(ctx, "user-1", "acme", team.Name); !errors.Is(err, iam.ErrTeamActiveReferences) {
		t.Fatalf("confirmed grant retirement error = %v, want active reference conflict", err)
	}
	if _, err := iamStore.DeactivateClusterAccessGrant(ctx, org.ID, grant.ID, 2); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteTeam(ctx, "user-1", "acme", team.Name); err != nil {
		t.Fatalf("deactivated grant blocked retirement: %v", err)
	}
	if _, err := svc.CreatePureTeam(ctx, "user-1", "acme", team.Name); err != nil {
		t.Fatal(err)
	}
	var clusterHistory int
	var grantState string
	if err := database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM iam_resource_policy_version_clusters WHERE org_id=$1 AND cluster_id='cluster-a'),
		(SELECT state FROM cluster_access_grants WHERE org_id=$1 AND id=$2)`, org.ID, grant.ID).Scan(&clusterHistory, &grantState); err != nil {
		t.Fatal(err)
	}
	if clusterHistory != 1 || grantState != string(iam.GrantDeactivated) {
		t.Fatalf("history after reactivation = cluster refs:%d grant state:%s", clusterHistory, grantState)
	}

	proposedTeam, err := svc.CreatePureTeam(ctx, "user-1", "acme", "proposed-only")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := iamStore.CreateClusterAccessGrant(ctx, org.ID, "cluster-a", proposedTeam.Name, iam.ClusterAccessViewer, "user-1"); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteTeam(ctx, "user-1", "acme", proposedTeam.Name); err != nil {
		t.Fatalf("proposed grant blocked retirement: %v", err)
	}
}

func TestDeleteTeamRejectsOnlyActiveIAMReferencesBeforeKeycloak(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	svc := tenancy.NewService(database, idp, tenancy.NewStore(), audit.NewStore())
	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	team, err := svc.CreateTeam(ctx, "user-1", "acme", "temporary", "viewer")
	if err != nil {
		t.Fatal(err)
	}
	iamStore := iam.NewStore(database)
	binding := iam.RoleBinding{
		DocumentMeta: iam.DocumentMeta{OrgID: org.ID, Name: "temporary-viewer"},
		RoleRef:      "viewer",
		Subjects:     []iam.Subject{{Kind: iam.SubjectTeam, Name: team.Name}},
	}
	if _, err := iamStore.ApplyBundle(ctx, iam.Bundle{RoleBindings: []iam.RoleBinding{binding}}, iam.ApplyOptions{ExpectedRevision: 1}); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteTeam(ctx, "user-1", "acme", team.Name); !errors.Is(err, iam.ErrTeamActiveReferences) {
		t.Fatalf("DeleteTeam active reference error = %v, want iam.ErrTeamActiveReferences", err)
	}
	if _, exists := idp.groupIDs[team.KeycloakGroupPath]; !exists {
		t.Fatal("actively referenced team was deleted from Keycloak")
	}
	var present int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM teams WHERE org_id=$1 AND id=$2 AND deleted_at IS NULL`, org.ID, team.ID).Scan(&present); err != nil {
		t.Fatal(err)
	}
	if present != 1 {
		t.Fatal("actively referenced team was removed from desired state")
	}

	if _, err := iamStore.DeleteRoleBinding(ctx, org.ID, binding.Name, 2); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteTeam(ctx, "user-1", "acme", team.Name); err != nil {
		t.Fatalf("DeleteTeam with only inactive history: %v", err)
	}
	var retired, versions int
	if err := database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM teams WHERE org_id=$1 AND id=$2 AND deleted_at IS NOT NULL),
		(SELECT count(*) FROM iam_role_binding_versions v JOIN iam_role_bindings b ON b.org_id=v.org_id AND b.id=v.binding_id WHERE b.org_id=$1 AND b.name='temporary-viewer')`, org.ID, team.ID).
		Scan(&retired, &versions); err != nil {
		t.Fatal(err)
	}
	if retired != 1 || versions != 1 {
		t.Fatalf("retirement/history = retired:%d versions:%d, want 1/1", retired, versions)
	}

	recreated, err := svc.CreatePureTeam(ctx, "user-1", "acme", team.Name)
	if err != nil {
		t.Fatalf("reactivate retired team: %v", err)
	}
	if recreated.ID != team.ID {
		t.Fatalf("reactivated team ID = %q, want stable %q", recreated.ID, team.ID)
	}
	var activeRows, memberships, activeBindings int
	if err := database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM teams WHERE org_id=$1 AND id=$2 AND deleted_at IS NULL),
		(SELECT count(*) FROM team_memberships WHERE org_id=$1 AND team_id=$2),
		(SELECT count(*) FROM iam_role_bindings WHERE org_id=$1 AND name='temporary-viewer' AND active AND deleted_at IS NULL)`, org.ID, team.ID).
		Scan(&activeRows, &memberships, &activeBindings); err != nil {
		t.Fatal(err)
	}
	if activeRows != 1 || memberships != 0 || activeBindings != 0 {
		t.Fatalf("reactivation restored unintended state: active:%d memberships:%d bindings:%d", activeRows, memberships, activeBindings)
	}
	if err := svc.DeleteTeam(ctx, "user-1", "acme", team.Name); err != nil {
		t.Fatalf("second retirement: %v", err)
	}
}
