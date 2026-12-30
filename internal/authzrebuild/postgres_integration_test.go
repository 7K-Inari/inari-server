//go:build integration

package authzrebuild

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
)

func integrationDatabase(t *testing.T) *db.DB {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatalf("new database: %v", err)
	}
	return database
}

func seedCompleteProjection(t *testing.T, database *db.DB) {
	t.Helper()
	ctx := context.Background()
	statements := []string{
		`INSERT INTO organizations (id,slug,display_name,keycloak_org_id,status) VALUES
		 ('org:acme','acme','Acme','kc-acme','active'),
		 ('org:empty','empty','Empty','kc-empty','active'),
		 ('org:deleting','deleting','Deleting','kc-deleting','deleting')`,
		`INSERT INTO roles (id,org_id,name,display_name,permissions) VALUES
		 ('11111111-1111-1111-1111-111111111111','org:acme','admin','Admin','["tenant.read","catalog.manage"]')`,
		`INSERT INTO users (id,email) VALUES ('u1','u1@example.com')`,
		`INSERT INTO teams (id,org_id,name,role_id,keycloak_group_path) VALUES
		 ('22222222-2222-2222-2222-222222222222','org:acme','admins','11111111-1111-1111-1111-111111111111','tenant-acme/admins')`,
		`INSERT INTO clusters (id,org_id,name,state) VALUES
		 ('cluster:c1','org:acme','prod','active'),
		 ('cluster:revoked','org:acme','revoked','revoked')`,
		`INSERT INTO cloud_accounts (id,org_id,account_id,role_arn) VALUES
		 ('cloudaccount:a1','org:acme','123456789012','arn:aws:iam::123456789012:role/inari')`,
		`INSERT INTO catalog_items (id,source,name) VALUES
		 ('component:acme--web','platform','web'),
		 ('platform:keycloak','platform','keycloak')`,
		`INSERT INTO catalog_item_versions (item_id,version,payload) VALUES
		 ('component:acme--web','0.1.0','{"orgId":"org:acme"}')`,
		`INSERT INTO resource_instances (id,org_id,cluster_id,catalog_item_id,version,spec) VALUES
		 ('i1','org:acme','cluster:c1','component:acme--web','0.1.0','{}')`,
		`INSERT INTO policy_packs (id,org_id,name,engine,version) VALUES
		 ('policypack:p1','org:acme','baseline','kyverno','v1')`,
		`INSERT INTO cluster_sets (id,org_id,name) VALUES ('clusterset:s1','org:acme','production')`,
		`INSERT INTO tenant_zones (id,slug,display_name,owner_org_id,org_id,ou_id,region,management_account_id,state) VALUES
		 ('zone:z1','z1','Zone 1','org:acme','org:acme','ou-1','us-east-1','cloudaccount:a1','active')`,
		`INSERT INTO extensions (id,org_id,name,version) VALUES ('extension:e1','org:acme','example','v1')`,
		`INSERT INTO rollouts (id,org_id,name,kind) VALUES ('rollout:r1','org:acme','rollout','progressive')`,
		`INSERT INTO drift_events (id,org_id,cluster_id,kind,status) VALUES ('drift:d1','org:acme','cluster:c1','deployment','resolved')`,
		`INSERT INTO resource_targets (id,org_id,name,resource_kind,resource_id,capability) VALUES
		 ('rt1','org:acme','production','cluster','cluster:c1','deployment')`,
		`INSERT INTO resource_target_grants (target_id,org_id,team_id,relation) VALUES
		 ('rt1','org:acme','22222222-2222-2222-2222-222222222222','view')`,
	}
	for _, statement := range statements {
		if _, err := database.Pool.Exec(ctx, statement); err != nil {
			t.Fatalf("seed: %v\n%s", err, statement)
		}
	}
}

func TestPostgresSourceAndRoleSyncExcludeSoftDeletedTeams(t *testing.T) {
	database := integrationDatabase(t)
	seedCompleteProjection(t, database)
	ctx := context.Background()
	const activeTeamID = "33333333-3333-3333-3333-333333333333"
	if _, err := database.Pool.Exec(ctx, `INSERT INTO teams(id,org_id,name,role_id,keycloak_group_path)
		VALUES ($1,'org:acme','operators','11111111-1111-1111-1111-111111111111','tenant-acme/operators')`, activeTeamID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE teams SET deleted_at=now() WHERE id='22222222-2222-2222-2222-222222222222'`); err != nil {
		t.Fatal(err)
	}
	source := NewPostgresSourceFromDB(database)
	scope, err := source.ListRoleScope(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(scope.Teams) != 1 || scope.Teams[0].TeamID != activeTeamID || scope.Teams[0].RoleID != "11111111-1111-1111-1111-111111111111" {
		t.Fatalf("role scope after soft delete = %+v, want only unchanged active team", scope.Teams)
	}

	store := &memorySnapshotStore{}
	if err := authz.NewOrgRoleSync(store, source).SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	retiredUserset := authz.TeamMemberUserset("22222222-2222-2222-2222-222222222222")
	activeUserset := authz.TeamMemberUserset(activeTeamID)
	var retired, active int
	for _, tuple := range store.tuples {
		if tuple.User == retiredUserset {
			retired++
		}
		if tuple.User == activeUserset && tuple.Relation == authz.RelationTenantRead {
			active++
		}
	}
	if retired != 0 || active != 1 {
		t.Fatalf("role sync tuples = retired:%d activeRead:%d, want 0/1; all=%+v", retired, active, store.tuples)
	}
}

func TestPostgresSourceCompleteSnapshot(t *testing.T) {
	database := integrationDatabase(t)
	seedCompleteProjection(t, database)
	source := NewPostgresSourceFromDB(database)
	snapshot, err := source.LoadPostgreSQL(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	projection, err := BuildProjection(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(projection.ActiveOrganizations, []string{"org:acme", "org:empty"}) {
		t.Fatalf("active organizations = %v", projection.ActiveOrganizations)
	}
	if len(projection.Teams) != 1 || projection.Teams[0].GroupPath != "tenant-acme/admins" {
		t.Fatalf("teams = %+v", projection.Teams)
	}
	for _, object := range []string{
		"cluster:c1", "catalog_item:component/acme--web", "resource_instance:i1",
		"cloud_account:a1", "policy_pack:p1", "cluster_set:s1", "tenant_zone:z1",
		"extension:e1", "rollout:r1", "drift_event:d1", "resource_target:rt1",
	} {
		found := false
		for _, tuple := range projection.Tuples {
			if tuple.Object == object && tuple.Relation == authz.RelationParent {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing parent for %s in %+v", object, projection.Tuples)
		}
	}
	scope, err := source.ListRoleScope(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(scope.Organizations, []string{"org:acme", "org:empty"}) || len(scope.Teams) != 1 {
		t.Fatalf("role scope = %+v", scope)
	}
	groups, err := source.ListTeamGroups(context.Background())
	if err != nil || len(groups) != 1 {
		t.Fatalf("groups = %+v, err = %v", groups, err)
	}
}
