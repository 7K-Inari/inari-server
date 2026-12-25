//go:build integration

package authzrebuild

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/types"
	"github.com/7K-Inari/inari-server/test/load/agentfleet/authzmatrix"
)

const (
	operatorRoleID = "33333333-3333-3333-3333-333333333333"
	operatorTeamID = "44444444-4444-4444-4444-444444444444"
	editorRoleID   = "55555555-5555-5555-5555-555555555555"
	editorTeamID   = "66666666-6666-6666-6666-666666666666"
	viewerRoleID   = "77777777-7777-7777-7777-777777777777"
	viewerTeamID   = "88888888-8888-8888-8888-888888888888"
	customRoleID   = "99999999-9999-9999-9999-999999999999"
	customTeamID   = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
)

var matrixRoleTeams = map[string]struct {
	roleID      string
	teamID      string
	roleName    string
	permissions []string
}{
	"admin":    {"11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222", "admin", authz.BuiltinRolePermissions(authz.BuiltinRoleAdmin)},
	"operator": {operatorRoleID, operatorTeamID, "operator", authz.BuiltinRolePermissions(authz.BuiltinRoleOperator)},
	"editor":   {editorRoleID, editorTeamID, "editor", authz.BuiltinRolePermissions(authz.BuiltinRoleEditor)},
	"viewer":   {viewerRoleID, viewerTeamID, "viewer", authz.BuiltinRolePermissions(authz.BuiltinRoleViewer)},
	"custom":   {customRoleID, customTeamID, "custom", []string{authz.PermTenantRead, authz.PermDeploymentsCreate}},
}

func seedAuthorizationMatrix(t *testing.T, database *db.DB) {
	t.Helper()
	seedCompleteProjection(t, database)
	ctx := context.Background()
	for persona, roleTeam := range matrixRoleTeams {
		permissions, err := json.Marshal(roleTeam.permissions)
		if err != nil {
			t.Fatal(err)
		}
		if persona == "admin" {
			if _, err := database.Pool.Exec(ctx, `UPDATE roles SET permissions=$1 WHERE id=$2`, permissions, roleTeam.roleID); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if _, err := database.Pool.Exec(ctx, `INSERT INTO roles (id,org_id,name,display_name,permissions) VALUES ($1,'org:acme',$2,$2,$3)`,
			roleTeam.roleID, roleTeam.roleName, permissions); err != nil {
			t.Fatal(err)
		}
		if _, err := database.Pool.Exec(ctx, `INSERT INTO teams (id,org_id,name,role_id,keycloak_group_path) VALUES ($1,'org:acme',$2,$3,$4)`,
			roleTeam.teamID, persona, roleTeam.roleID, "tenant-acme/"+persona); err != nil {
			t.Fatal(err)
		}
	}
	for teamID, relation := range map[string]string{operatorTeamID: "use", editorTeamID: "provision"} {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO resource_target_grants (target_id,org_id,team_id,relation) VALUES ('rt1','org:acme',$1,$2)`, teamID, relation); err != nil {
			t.Fatal(err)
		}
	}
}

type matrixKeycloak struct{}

func (matrixKeycloak) ListGroupMemberUsers(_ context.Context, path string) ([]*types.User, error) {
	persona := strings.TrimPrefix(path, "tenant-acme/")
	if persona == "admins" {
		persona = "admin"
	}
	switch persona {
	case "admin", "operator", "editor", "viewer", "custom":
		return []*types.User{{ID: "u-" + persona}}, nil
	default:
		return nil, fmt.Errorf("unexpected group %q", path)
	}
}
func (matrixKeycloak) ListGroupMembers(context.Context, string) ([]string, error) {
	return []string{"root"}, nil
}

func openFGAEndpoint(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	endpoint, err := testutil.SharedOpenFGA(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	if !strings.HasPrefix(endpoint, "http://") && !strings.HasPrefix(endpoint, "https://") {
		endpoint = "http://" + endpoint
	}
	return endpoint
}

func newIntegrationFGAStore(t *testing.T, endpoint, name string) *authz.OpenFGAStore {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	store, err := authz.NewOpenFGAStore(ctx, endpoint, name)
	if err != nil {
		t.Fatalf("new OpenFGA store %s: %v", name, err)
	}
	return store
}

func newUniqueFGAStore(t *testing.T, endpoint, prefix string) *authz.OpenFGAStore {
	t.Helper()
	return newIntegrationFGAStore(t, endpoint, fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano()))
}

func expectedMatrixTuples() []authz.Tuple {
	var tuples []authz.Tuple
	for persona, roleTeam := range matrixRoleTeams {
		for _, permission := range roleTeam.permissions {
			relation, _ := authz.PermissionRelation(permission)
			tuples = append(tuples, authz.Tuple{User: authz.TeamMemberUserset(roleTeam.teamID), Relation: relation, Object: authz.OrgObject("org:acme")})
		}
		tuples = append(tuples, authz.Tuple{User: authz.UserObject("u-" + persona), Relation: authz.RelationMember, Object: authz.TeamObject(roleTeam.teamID)})
	}
	tuples = append(tuples,
		authz.Tuple{User: authz.UserObject("root"), Relation: authz.RelationOrgCreator, Object: authz.ObjectPlatform},
		authz.Tuple{User: authz.OrgObject("org:acme"), Relation: authz.RelationParent, Object: authz.ClusterObject("cluster:c1")},
		authz.Tuple{User: authz.OrgObject("org:acme"), Relation: authz.RelationParent, Object: authz.CatalogItemObject("component:acme--web")},
		authz.Tuple{User: authz.ClusterObject("cluster:c1"), Relation: authz.RelationParent, Object: authz.ResourceInstanceObject("i1")},
		authz.Tuple{User: authz.OrgObject("org:acme"), Relation: authz.RelationParent, Object: authz.CloudAccountObject("cloudaccount:a1")},
		authz.Tuple{User: authz.OrgObject("org:acme"), Relation: authz.RelationParent, Object: authz.PolicyPackObject("policypack:p1")},
		authz.Tuple{User: authz.OrgObject("org:acme"), Relation: authz.RelationParent, Object: authz.ClusterSetObject("clusterset:s1")},
		authz.Tuple{User: authz.OrgObject("org:acme"), Relation: authz.RelationParent, Object: authz.TenantZoneObject("zone:z1")},
		authz.Tuple{User: authz.OrgObject("org:acme"), Relation: authz.RelationParent, Object: authz.ExtensionObject("extension:e1")},
		authz.Tuple{User: authz.OrgObject("org:acme"), Relation: authz.RelationParent, Object: authz.RolloutObject("rollout:r1")},
		authz.Tuple{User: authz.OrgObject("org:acme"), Relation: authz.RelationParent, Object: authz.DriftEventObject("drift:d1")},
		authz.Tuple{User: authz.OrgObject("org:acme"), Relation: authz.RelationParent, Object: authz.ResourceTargetObject("rt1")},
		authz.Tuple{User: authz.TeamMemberUserset(matrixRoleTeams["admin"].teamID), Relation: authz.RelationViewGrant, Object: authz.ResourceTargetObject("rt1")},
		authz.Tuple{User: authz.TeamMemberUserset(operatorTeamID), Relation: authz.RelationUseGrant, Object: authz.ResourceTargetObject("rt1")},
		authz.Tuple{User: authz.TeamMemberUserset(editorTeamID), Relation: authz.RelationProvisionGrant, Object: authz.ResourceTargetObject("rt1")},
	)
	return authz.CanonicalTuples(tuples)
}

func assertCheck(t *testing.T, store *authz.OpenFGAStore, user, relation, object string, want bool, count *int) {
	t.Helper()
	got, err := store.Check(context.Background(), user, relation, object)
	if err != nil {
		t.Fatalf("Check %s#%s@%s: %v", relation, user, object, err)
	}
	*count++
	if got != want {
		t.Errorf("Check %s#%s@%s = %t, want %t", user, relation, object, got, want)
	}
}

func TestEmptyStoreRebuildAllowDenyEquivalence(t *testing.T) {
	database := integrationDatabase(t)
	seedAuthorizationMatrix(t, database)
	endpoint := openFGAEndpoint(t)
	reference := newUniqueFGAStore(t, endpoint, "authz-reference")
	rebuilt := newUniqueFGAStore(t, endpoint, "authz-rebuilt")
	expectedTuples := expectedMatrixTuples()
	if err := reference.WriteTuples(context.Background(), expectedTuples); err != nil {
		t.Fatalf("write independent reference: %v", err)
	}
	source := NewSource(NewPostgresSourceFromDB(database), matrixKeycloak{}, "platform-admins")
	report, err := NewRebuilder(source, rebuilt).RebuildAndVerify(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !report.Verified || report.ActiveOrganizations != 2 || report.Teams != 5 || report.Desired != len(expectedTuples) {
		t.Fatalf("report = %+v, expected tuples = %d", report, len(expectedTuples))
	}
	second, err := NewRebuilder(source, rebuilt).RebuildAndVerify(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if second.Added != 0 || second.Deleted != 0 {
		t.Fatalf("second rebuild was not a no-op: %+v", second)
	}

	checks := 0
	canonical, err := authzmatrix.NewEvaluator(authz.ModelV1(), expectedTuples, nil)
	if err != nil {
		t.Fatal(err)
	}
	assertMatrixCheck := func(store *authz.OpenFGAStore, user, relation, object string, want bool) {
		t.Helper()
		expected, err := canonical.Check(user, relation, object)
		if err != nil {
			t.Fatalf("canonical Check %s#%s@%s: %v", relation, user, object, err)
		}
		if expected != want {
			t.Errorf("canonical expectation %s#%s@%s = %t, established matrix wants %t", relation, user, object, expected, want)
		}
		assertCheck(t, store, user, relation, object, want, &checks)
	}

	personas := []string{"admin", "operator", "editor", "viewer", "custom", "outsider"}
	for _, permission := range authz.PermissionCatalog() {
		relation, _ := authz.PermissionRelation(permission.Slug)
		for _, persona := range personas {
			roleTeam, known := matrixRoleTeams[persona]
			want := known && slices.Contains(roleTeam.permissions, permission.Slug)
			user := authz.UserObject("u-" + persona)
			assertMatrixCheck(rebuilt, user, relation, authz.OrgObject("org:acme"), want)
			assertMatrixCheck(reference, user, relation, authz.OrgObject("org:acme"), want)
			assertMatrixCheck(rebuilt, user, relation, authz.OrgObject("org:empty"), false)
		}
	}
	childCases := []struct {
		object, relation, permission string
	}{
		{authz.ClusterObject("cluster:c1"), authz.RelationOperator, authz.PermClustersRegister},
		{authz.ClusterObject("cluster:c1"), authz.RelationViewer, authz.PermTenantRead},
		{authz.ClusterObject("cluster:c1"), authz.RelationKubectl, authz.PermClustersKubectl},
		{authz.CatalogItemObject("component:acme--web"), authz.RelationDeployer, authz.PermCatalogManage},
		{authz.CatalogItemObject("component:acme--web"), authz.RelationViewer, authz.PermTenantRead},
		{authz.ResourceInstanceObject("i1"), authz.RelationEditor, authz.PermClustersRegister},
		{authz.ResourceInstanceObject("i1"), authz.RelationViewer, authz.PermTenantRead},
		{authz.CloudAccountObject("cloudaccount:a1"), authz.RelationOperator, authz.PermCloudAccountsManage},
		{authz.PolicyPackObject("policypack:p1"), authz.RelationOperator, authz.PermPoliciesManage},
		{authz.ClusterSetObject("clusterset:s1"), authz.RelationOperator, authz.PermFleetManage},
		{authz.TenantZoneObject("zone:z1"), authz.RelationOperator, authz.PermZonesManage},
		{authz.ExtensionObject("extension:e1"), authz.RelationInvoke, authz.PermExtensionsInvoke},
		{authz.RolloutObject("rollout:r1"), authz.RelationOperator, authz.PermDeploymentsCreate},
		{authz.DriftEventObject("drift:d1"), authz.RelationViewer, authz.PermTenantRead},
	}
	for _, child := range childCases {
		for _, persona := range personas {
			roleTeam, known := matrixRoleTeams[persona]
			want := known && slices.Contains(roleTeam.permissions, child.permission)
			assertMatrixCheck(rebuilt, authz.UserObject("u-"+persona), child.relation, child.object, want)
			assertMatrixCheck(reference, authz.UserObject("u-"+persona), child.relation, child.object, want)
		}
	}
	for _, persona := range personas {
		roleTeam, known := matrixRoleTeams[persona]
		manage := known && slices.Contains(roleTeam.permissions, authz.PermResourceTargetsManage)
		for _, relation := range []string{authz.RelationViewer, authz.RelationUse, authz.RelationProvision} {
			want := manage || (persona == "editor" && relation != authz.RelationUse)
			assertMatrixCheck(rebuilt, authz.UserObject("u-"+persona), relation, authz.ResourceTargetObject("rt1"), want)
			assertMatrixCheck(reference, authz.UserObject("u-"+persona), relation, authz.ResourceTargetObject("rt1"), want)
		}
	}
	assertMatrixCheck(rebuilt, authz.UserObject("root"), authz.RelationOrgCreator, authz.ObjectPlatform, true)
	assertMatrixCheck(rebuilt, authz.UserObject("removed-admin"), authz.RelationOrgCreator, authz.ObjectPlatform, false)
	for _, persona := range []string{"admin", "outsider"} {
		for _, store := range []*authz.OpenFGAStore{reference, rebuilt} {
			objects, err := store.ListObjects(context.Background(), authz.UserObject("u-"+persona), authz.RelationViewer, authz.TypeResourceTarget)
			if err != nil {
				t.Fatal(err)
			}
			slices.Sort(objects)
			want := []string(nil)
			if persona == "admin" {
				want = []string{authz.ResourceTargetObject("rt1")}
			}
			if !slices.Equal(objects, want) {
				t.Errorf("ListObjects %s = %v, want %v", persona, objects, want)
			}
			checks++
		}
	}
	t.Logf("allow/deny equivalence checks = %d, desired tuples = %d", checks, report.Desired)
}

type rejectingKeycloakReader struct {
	calls int
}

func (r *rejectingKeycloakReader) ListGroupMemberUsers(_ context.Context, path string) ([]*types.User, error) {
	r.calls++
	return nil, fmt.Errorf("unexpected team membership lookup for %q", path)
}

func (r *rejectingKeycloakReader) ListGroupMembers(_ context.Context, path string) ([]string, error) {
	r.calls++
	return nil, fmt.Errorf("unexpected platform membership lookup for %q", path)
}

func TestEmptyGroupPathRebuildRejectsSourceBeforeRevocation(t *testing.T) {
	database := integrationDatabase(t)
	seedCompleteProjection(t, database)
	if _, err := database.Pool.Exec(context.Background(), `UPDATE teams SET keycloak_group_path='' WHERE id='22222222-2222-2222-2222-222222222222'`); err != nil {
		t.Fatal(err)
	}
	store := newUniqueFGAStore(t, openFGAEndpoint(t), "authz-empty-group-path")
	stale := authz.Tuple{
		User: authz.UserObject("u1"), Relation: authz.RelationMember,
		Object: authz.TeamObject("22222222-2222-2222-2222-222222222222"),
	}
	if err := store.WriteTuples(context.Background(), []authz.Tuple{stale}); err != nil {
		t.Fatal(err)
	}
	keycloak := &rejectingKeycloakReader{}
	source := NewSource(NewPostgresSourceFromDB(database), keycloak, "platform-admins")
	report, err := NewRebuilder(source, store).RebuildAndVerify(context.Background())
	if err == nil || report.Verified || !strings.Contains(err.Error(), "no Keycloak group path") {
		t.Fatalf("empty group path was not rejected cleanly: report=%+v err=%v", report, err)
	}
	if keycloak.calls != 0 {
		t.Fatalf("Keycloak calls = %d, want no membership lookup for invalid source", keycloak.calls)
	}
	actual, err := store.ReadTuples(context.Background(), stale.Object, stale.Relation)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(actual, []authz.Tuple{stale}) {
		t.Fatalf("membership changed after rejected source: %+v", actual)
	}
}

func TestDirtyStoreRebuildRetractsDeletedState(t *testing.T) {
	database := integrationDatabase(t)
	seedAuthorizationMatrix(t, database)
	store := newUniqueFGAStore(t, openFGAEndpoint(t), "authz-dirty")
	breakGlass := authz.Tuple{User: authz.UserObject("break-glass"), Relation: authz.RelationSuperuser, Object: authz.ObjectPlatform}
	stale := []authz.Tuple{
		breakGlass,
		{User: authz.TeamMemberUserset("deleted-team"), Relation: authz.RelationTenantAdmin, Object: authz.OrgObject("org:deleted")},
		{User: authz.UserObject("deleted-user"), Relation: authz.RelationMember, Object: authz.TeamObject("deleted-team")},
		{User: authz.OrgObject("org:deleted"), Relation: authz.RelationParent, Object: authz.ClusterObject("deleted-cluster")},
		{User: authz.TeamMemberUserset("deleted-team"), Relation: authz.RelationViewGrant, Object: authz.ResourceTargetObject("deleted-target")},
	}
	if err := store.WriteTuples(context.Background(), stale); err != nil {
		t.Fatal(err)
	}
	source := NewSource(NewPostgresSourceFromDB(database), matrixKeycloak{}, "platform-admins")
	report, err := NewRebuilder(source, store).RebuildAndVerify(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if report.PreservedUnmanaged != 1 {
		t.Fatalf("preserved = %d, want break-glass superuser", report.PreservedUnmanaged)
	}
	for _, tuple := range stale[1:] {
		actual, err := store.ReadTuples(context.Background(), tuple.Object, tuple.Relation)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(actual, tuple) {
			t.Errorf("stale tuple remains: %+v", tuple)
		}
	}
	assertCheck(t, store, authz.UserObject("break-glass"), authz.RelationOrgCreator, authz.ObjectPlatform, true, new(int))
}

func TestConcurrentRebuildersConverge(t *testing.T) {
	database := integrationDatabase(t)
	seedAuthorizationMatrix(t, database)
	endpoint := openFGAEndpoint(t)
	name := fmt.Sprintf("authz-concurrent-%d", time.Now().UnixNano())
	first := newIntegrationFGAStore(t, endpoint, name)
	second := newIntegrationFGAStore(t, endpoint, name)
	sourceA := NewSource(NewPostgresSourceFromDB(database), matrixKeycloak{}, "platform-admins")
	sourceB := NewSource(NewPostgresSourceFromDB(database), matrixKeycloak{}, "platform-admins")
	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, errs[0] = NewRebuilder(sourceA, first).RebuildAndVerify(context.Background())
	}()
	go func() {
		defer wg.Done()
		_, errs[1] = NewRebuilder(sourceB, second).RebuildAndVerify(context.Background())
	}()
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}
