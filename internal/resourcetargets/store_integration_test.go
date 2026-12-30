//go:build integration

package resourcetargets

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
)

func setupStore(t *testing.T) (*db.DB, context.Context, string, string) {
	t.Helper()
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations (id, slug, display_name, keycloak_org_id)
		VALUES ('org:store', 'store', 'Store', 'kc-store'), ('org:other', 'other', 'Other', 'kc-other')`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO clusters (id, org_id, name)
		VALUES ('cluster:store', 'org:store', 'store')`); err != nil {
		t.Fatal(err)
	}
	var roleID, teamID string
	if err := database.Pool.QueryRow(ctx, `INSERT INTO roles (org_id, name, display_name, permissions)
		VALUES ('org:store', 'custom', 'Custom', '["tenant.read","deployments.create"]') RETURNING id`).Scan(&roleID); err != nil {
		t.Fatal(err)
	}
	if err := database.Pool.QueryRow(ctx, `INSERT INTO teams (org_id, name, role_id, keycloak_group_path)
		VALUES ('org:store', 'developers', $1, '/tenant-store/developers') RETURNING id`, roleID).Scan(&teamID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO users (id) VALUES ('alice')`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organization_members(org_id,user_id) VALUES ('org:store','alice')`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO team_memberships(org_id,team_id,user_id)
		VALUES ('org:store',$1,'alice')`, teamID); err != nil {
		t.Fatal(err)
	}
	var legacyRows int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM memberships`).Scan(&legacyRows); err != nil {
		t.Fatal(err)
	}
	if legacyRows != 0 {
		t.Fatalf("fixture requires zero legacy membership rows, got %d", legacyRows)
	}
	return database, ctx, teamID, roleID
}

func testTarget(id string) *Target {
	return &Target{
		ID: id, OrgID: "org:store", Name: "shared", ResourceRef: TargetResourceRef{Kind: ResourceKindCluster, ID: "cluster:store"},
		Capabilities: []string{CapabilityDeploymentCluster}, Config: json.RawMessage(`{}`), Enabled: true, Revision: 1,
	}
}

func TestStoreTargetRevisionAndGrantFence(t *testing.T) {
	database, ctx, teamID, _ := setupStore(t)
	s := NewStore()
	target := testTarget("target-1")
	if err := s.Create(ctx, database.Pool, target); err != nil {
		t.Fatalf("create: %v", err)
	}
	got, err := s.Get(ctx, database.Pool, target.OrgID, target.ID)
	if err != nil {
		t.Fatalf("created target was not persisted: %v", err)
	}
	if got.Revision != 1 || got.Capability() != CapabilityDeploymentCluster {
		t.Errorf("got = %+v", got)
	}
	if _, err := s.Get(ctx, database.Pool, "org:other", target.ID); !errors.Is(err, ErrTargetNotFound) {
		t.Errorf("cross-org get = %v, want not found", err)
	}
	byResource, err := s.GetByResource(ctx, database.Pool, target.OrgID, CapabilityDeploymentCluster, target.ResourceRef)
	if err != nil || byResource.ID != target.ID {
		t.Fatalf("get by resource = %+v, %v", byResource, err)
	}

	got.Name = "renamed"
	if err := s.Update(ctx, database.Pool, got, 0); !errors.Is(err, ErrStaleRevision) {
		t.Errorf("stale update = %v, want ErrStaleRevision", err)
	}
	if err := s.Update(ctx, database.Pool, got, 1); err != nil {
		t.Fatalf("update: %v", err)
	}
	if got.Revision != 2 {
		t.Errorf("revision = %d, want 2", got.Revision)
	}

	grant := &Grant{TargetID: target.ID, TeamID: teamID, Relation: ActionUse, CreatedBy: "user:admin"}
	if err := s.SetGrant(ctx, database.Pool, grant); err != nil {
		t.Fatalf("set grant: %v", err)
	}
	allowed, err := s.GrantAllows(ctx, database.Pool, target.OrgID, "alice", []string{target.ID}, ActionUse)
	if err != nil || !allowed[target.ID] {
		t.Errorf("use fence = %v, %v", allowed, err)
	}
	allowed, err = s.GrantAllows(ctx, database.Pool, target.OrgID, "alice", []string{target.ID}, ActionProvision)
	if err != nil || allowed[target.ID] {
		t.Errorf("use grant must not satisfy provision: %v, %v", allowed, err)
	}
	grant.Relation = ActionView
	if err := s.SetGrant(ctx, database.Pool, grant); err != nil {
		t.Fatal(err)
	}
	allowed, err = s.GrantAllows(ctx, database.Pool, target.OrgID, "alice", []string{target.ID}, ActionUse)
	if err != nil || allowed[target.ID] {
		t.Errorf("downgraded grant still allows use: %v, %v", allowed, err)
	}
	if err := s.DeleteGrant(ctx, database.Pool, target.OrgID, target.ID, teamID); err != nil {
		t.Fatal(err)
	}
	allowed, err = s.GrantAllows(ctx, database.Pool, target.OrgID, "alice", []string{target.ID}, ActionView)
	if err != nil || allowed[target.ID] {
		t.Errorf("revoked grant still allows view: %v, %v", allowed, err)
	}
}

func TestGrantAllowsRequiresActivePureOrganizationAndTeamMembership(t *testing.T) {
	database, ctx, teamID, _ := setupStore(t)
	s := NewStore()
	if err := s.Create(ctx, database.Pool, testTarget("target-1")); err != nil {
		t.Fatal(err)
	}
	if err := s.SetGrant(ctx, database.Pool, &Grant{TargetID: "target-1", TeamID: teamID, Relation: ActionUse}); err != nil {
		t.Fatal(err)
	}
	allows := func() bool {
		t.Helper()
		allowed, err := s.GrantAllows(ctx, database.Pool, "org:store", "user:alice", []string{"target-1"}, ActionUse)
		if err != nil {
			t.Fatal(err)
		}
		return allowed["target-1"]
	}
	if !allows() {
		t.Fatal("active pure membership did not allow the granted target")
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE organization_members SET removed_at=now() WHERE org_id='org:store' AND user_id='alice'`); err != nil {
		t.Fatal(err)
	}
	if allows() {
		t.Fatal("removed organization member retained target access")
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE organization_members SET removed_at=NULL WHERE org_id='org:store' AND user_id='alice'`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `DELETE FROM team_memberships WHERE org_id='org:store' AND team_id=$1 AND user_id='alice'`, teamID); err != nil {
		t.Fatal(err)
	}
	if allows() {
		t.Fatal("stale team membership retained target access")
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO team_memberships(org_id,team_id,user_id) VALUES ('org:store',$1,'alice')`, teamID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE teams SET deleted_at=now() WHERE id=$1`, teamID); err != nil {
		t.Fatal(err)
	}
	if allows() {
		t.Fatal("retired team retained target access")
	}
	err := s.SetGrant(ctx, database.Pool, &Grant{TargetID: "target-1", TeamID: teamID, Relation: ActionProvision})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("grant on retired team error = %v, want ErrConflict", err)
	}
	var retiredRelation string
	if err := database.Pool.QueryRow(ctx, `SELECT relation FROM resource_target_grants WHERE target_id='target-1' AND team_id=$1`, teamID).Scan(&retiredRelation); err != nil {
		t.Fatal(err)
	}
	if retiredRelation != string(ActionUse) {
		t.Fatalf("retired team grant changed to %q, want unchanged %q", retiredRelation, ActionUse)
	}
	allowed, err := s.GrantAllows(ctx, database.Pool, "org:other", "alice", []string{"target-1"}, ActionUse)
	if err != nil || allowed["target-1"] {
		t.Fatalf("cross-organization fence = %v, %v; want deny", allowed, err)
	}
	var legacy int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM memberships`).Scan(&legacy); err != nil {
		t.Fatal(err)
	}
	if legacy != 0 {
		t.Fatalf("legacy membership rows = %d, want zero", legacy)
	}
}

func TestStoreRejectsDuplicateAndRevocationSurvivesStaleFGA(t *testing.T) {
	database, ctx, teamID, _ := setupStore(t)
	s := NewStore()
	if err := s.Create(ctx, database.Pool, testTarget("target-1")); err != nil {
		t.Fatal(err)
	}
	duplicate := testTarget("target-2")
	if err := s.Create(ctx, database.Pool, duplicate); !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate resource = %v, want conflict", err)
	}
	if err := s.SetGrant(ctx, database.Pool, &Grant{TargetID: "target-1", TeamID: teamID, Relation: ActionUse}); err != nil {
		t.Fatal(err)
	}
	// Deleting the DB grant is an immediate deny fence even when an
	// authorization cache still holds a previous allow.
	if err := s.DeleteGrant(ctx, database.Pool, "org:store", "target-1", teamID); err != nil {
		t.Fatal(err)
	}
	allowed, err := s.GrantAllows(ctx, database.Pool, "org:store", "alice", []string{"target-1"}, ActionUse)
	if err != nil {
		t.Fatal(err)
	}
	if allowed["target-1"] {
		t.Fatal("stale cached allow must not bypass a deleted DB grant")
	}
}

func TestStoreListAllQualifiesColumnsAndFiltersDeletingOrganizations(t *testing.T) {
	database, ctx, _, _ := setupStore(t)
	s := NewStore()
	if err := s.Create(ctx, database.Pool, testTarget("target-1")); err != nil {
		t.Fatal(err)
	}
	other := testTarget("target-other")
	other.OrgID = "org:other"
	other.ResourceRef.ID = "cluster:other"
	if _, err := database.Pool.Exec(ctx, "INSERT INTO clusters (id, org_id, name) VALUES ('cluster:other', 'org:other', 'other')"); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(ctx, database.Pool, other); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE organizations SET status='deleting' WHERE id='org:other'`); err != nil {
		t.Fatal(err)
	}

	targets, err := s.ListAll(ctx, database.Pool)
	if err != nil {
		t.Fatalf("list all: %v", err)
	}
	if len(targets) != 1 || targets[0].ID != "target-1" {
		t.Fatalf("list all = %+v, want only target-1 from the active organization", targets)
	}
}
