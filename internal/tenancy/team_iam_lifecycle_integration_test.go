//go:build integration

package tenancy_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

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
	deliverTenancyProjectionOutbox(t, database)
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
	proposed, err := iamStore.CreateClusterAccessGrant(ctx, org.ID, "cluster-a", proposedTeam.Name, iam.ClusterAccessViewer, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteTeam(ctx, "user-1", "acme", proposedTeam.Name); err != nil {
		t.Fatalf("proposed grant blocked retirement: %v", err)
	}
	if _, err := iamStore.ConfirmClusterAccessGrant(ctx, org.ID, proposed.ID, 1, "user-1"); !errors.Is(err, iam.ErrInactiveSubject) {
		t.Fatalf("confirmation after team retirement error = %v, want ErrInactiveSubject", err)
	}
}

func TestConcurrentBindingApplyAndTeamRetirementCannotDangleActiveReference(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	svc := tenancy.NewService(database, newFakeIdP(), tenancy.NewStore(), audit.NewStore())
	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	iamStore := iam.NewStore(database)
	var revision int64 = 1
	for iteration := 0; iteration < 16; iteration++ {
		name := fmt.Sprintf("race-%d", iteration)
		team, err := svc.CreatePureTeam(ctx, "user-1", "acme", name)
		if err != nil {
			t.Fatal(err)
		}
		binding := iam.RoleBinding{
			DocumentMeta: iam.DocumentMeta{OrgID: org.ID, Name: name},
			RoleRef:      "viewer",
			Subjects:     []iam.Subject{{Kind: iam.SubjectTeam, Name: name}},
		}
		start := make(chan struct{})
		applyResult := make(chan error, 1)
		deleteResult := make(chan error, 1)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, err := iamStore.ApplyBundle(ctx, iam.Bundle{RoleBindings: []iam.RoleBinding{binding}}, iam.ApplyOptions{ExpectedRevision: revision})
			applyResult <- err
		}()
		go func() {
			defer wg.Done()
			<-start
			deleteResult <- svc.DeleteTeam(ctx, "user-1", "acme", team.Name)
		}()
		close(start)
		wg.Wait()
		applyErr := <-applyResult
		deleteErr := <-deleteResult
		if applyErr == nil {
			revision++
		} else if !errors.Is(applyErr, iam.ErrInactiveSubject) && !errors.Is(applyErr, iam.ErrInvalidReference) {
			t.Fatalf("iteration %d apply error = %v", iteration, applyErr)
		}
		if deleteErr != nil && !errors.Is(deleteErr, iam.ErrTeamActiveReferences) {
			t.Fatalf("iteration %d delete error = %v", iteration, deleteErr)
		}
		var dangling int
		if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM iam_role_bindings b
			JOIN teams t ON t.org_id=b.org_id AND t.deleted_at IS NOT NULL
			JOIN iam_role_binding_versions v ON v.org_id=b.org_id AND v.binding_id=b.id AND v.version=b.active_version
			JOIN iam_role_binding_version_teams bt ON bt.org_id=b.org_id AND bt.binding_id=b.id AND bt.binding_version=b.active_version AND bt.team_id=t.id
			WHERE b.org_id=$1 AND b.name=$2 AND b.active AND b.deleted_at IS NULL`, org.ID, name).Scan(&dangling); err != nil {
			t.Fatal(err)
		}
		if dangling != 0 {
			t.Fatalf("iteration %d left active binding on retired team", iteration)
		}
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
	viewer, err := svc.GetRole(ctx, "acme", "viewer")
	if err != nil {
		t.Fatal(err)
	}
	if err := tenancy.NewStore().UpdateTeamRole(ctx, database.Pool, team.ID, viewer.ID); !errors.Is(err, tenancy.ErrTeamNotFound) {
		t.Fatalf("role mapping on retired team error = %v, want ErrTeamNotFound", err)
	}

	deliverTenancyProjectionOutbox(t, database)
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

type groupIDSignalIDP struct {
	*fakeIdP
	resolved chan struct{}
	once     sync.Once
}

func (f *groupIDSignalIDP) GroupID(ctx context.Context, path string) (string, error) {
	id, err := f.fakeIdP.GroupID(ctx, path)
	f.once.Do(func() { close(f.resolved) })
	return id, err
}

func TestDeleteTeamEventUsesRoleCurrentAtOrganizationLock(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := &groupIDSignalIDP{fakeIdP: newFakeIdP(), resolved: make(chan struct{})}
	svc := tenancy.NewService(database, idp, tenancy.NewStore(), audit.NewStore())
	org, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	team, err := svc.CreatePureTeam(ctx, "user-1", "acme", "temporary")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := svc.GetRole(ctx, "acme", "admin")
	if err != nil {
		t.Fatal(err)
	}
	lockTx, err := database.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lockTx.Rollback(context.Background()) }()
	if err := tenancy.NewStore().LockOrgForGuardrail(ctx, lockTx, org.ID); err != nil {
		t.Fatal(err)
	}
	deleteResult := make(chan error, 1)
	go func() { deleteResult <- svc.DeleteTeam(ctx, "user-1", "acme", team.Name) }()
	select {
	case <-idp.resolved:
	case <-time.After(10 * time.Second):
		t.Fatal("team deletion did not finish its preflight")
	}
	// Simulate a role mapping that commits after DeleteTeam's preflight read
	// but before its organization-locked transaction begins.
	if _, err := database.Pool.Exec(ctx, `UPDATE teams SET role_id=$2 WHERE id=$1`, team.ID, admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := lockTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-deleteResult; err != nil {
		t.Fatal(err)
	}
	var roleID string
	if err := database.Pool.QueryRow(ctx, `SELECT payload->>'roleId' FROM outbox
		WHERE org_id=$1 AND event_type='team.deleted' AND payload->>'teamId'=$2
		ORDER BY id DESC LIMIT 1`, org.ID, team.ID).Scan(&roleID); err != nil {
		t.Fatal(err)
	}
	if roleID != admin.ID {
		t.Fatalf("team.deleted roleId = %s, want current admin role %s", roleID, admin.ID)
	}
}
