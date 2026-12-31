//go:build integration

package tenancy_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/clusterregistry"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/tenancy"
)

// TestSeedPlatformOrg proves the reserved platform org is seeded end-to-end:
// Keycloak org + DB projection + default teams/groups + audit, with no
// creator membership (ADR-0005).
func TestSeedPlatformOrg(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	svc := tenancy.NewService(database, idp, tenancy.NewStore(), audit.NewStore())

	if err := svc.SeedPlatformOrg(ctx); err != nil {
		t.Fatalf("SeedPlatformOrg: %v", err)
	}

	org, err := svc.GetTenant(ctx, tenancy.PlatformOrgSlug)
	if err != nil {
		t.Fatalf("GetTenant(platform): %v", err)
	}
	if !strings.HasPrefix(org.ID, "org:kc-platform") {
		t.Errorf("org.ID = %q, want org:kc-platform-*", org.ID)
	}
	teams, err := svc.ListTeams(ctx, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(teams) != 4 {
		t.Fatalf("teams = %d, want 4", len(teams))
	}
	var paths []string
	for _, tm := range teams {
		paths = append(paths, tm.KeycloakGroupPath)
	}
	for _, want := range []string{"tenant-platform/platform-team", "tenant-platform/developers", "tenant-platform/viewers"} {
		found := false
		for _, p := range paths {
			if p == want {
				found = true
			}
		}
		if !found {
			t.Errorf("missing group path %q in %v", want, paths)
		}
	}
	if len(idp.groups) != 4 {
		t.Errorf("keycloak groups created = %v", idp.groups)
	}

	// No creator membership: seeding is actor-free.
	if got := idp.orgMembers[org.KeycloakOrgID]; len(got) != 0 {
		t.Errorf("org members = %v, want none", got)
	}
	if len(idp.grpMembers) != 0 {
		t.Errorf("group members = %v, want none", idp.grpMembers)
	}

	// Audit rows: 3 teams + 1 tenant, actor system:seed.
	events, err := audit.NewStore().List(ctx, database.Pool, org.ID, 10)
	if err != nil {
		t.Fatalf("audit list: %v", err)
	}
	if len(events) != 5 {
		t.Fatalf("audit events = %d, want 4", len(events))
	}
	for _, ev := range events {
		if ev.Actor != "system:seed" {
			t.Errorf("audit actor = %q, want system:seed", ev.Actor)
		}
	}
}

// TestSeedPlatformOrgIdempotent proves a second seed is a no-op: no duplicate
// Keycloak org, groups, teams, or audit rows.
func TestSeedPlatformOrgIdempotent(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	svc := tenancy.NewService(database, idp, tenancy.NewStore(), audit.NewStore())

	if err := svc.SeedPlatformOrg(ctx); err != nil {
		t.Fatalf("first seed: %v", err)
	}
	var firstDocuments int
	var firstRevision int64
	if err := database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM iam_policies p JOIN organizations o ON o.id=p.org_id AND o.slug=$1) +
		(SELECT count(*) FROM iam_roles r JOIN organizations o ON o.id=r.org_id AND o.slug=$1) +
		(SELECT count(*) FROM iam_role_bindings b JOIN organizations o ON o.id=b.org_id AND o.slug=$1) +
		(SELECT count(*) FROM iam_resource_policies rp JOIN organizations o ON o.id=rp.org_id AND o.slug=$1),
		(SELECT revision FROM iam_policy_sets ps JOIN organizations o ON o.id=ps.org_id AND o.slug=$1)`, tenancy.PlatformOrgSlug).
		Scan(&firstDocuments, &firstRevision); err != nil {
		t.Fatal(err)
	}
	if firstDocuments != 46 || firstRevision != 1 {
		t.Fatalf("first platform seed documents/revision = %d/%d, want 46/1", firstDocuments, firstRevision)
	}
	if err := svc.SeedPlatformOrg(ctx); err != nil {
		t.Fatalf("second seed: %v", err)
	}
	var secondDocuments int
	var secondRevision int64
	if err := database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM iam_policies p JOIN organizations o ON o.id=p.org_id AND o.slug=$1) +
		(SELECT count(*) FROM iam_roles r JOIN organizations o ON o.id=r.org_id AND o.slug=$1) +
		(SELECT count(*) FROM iam_role_bindings b JOIN organizations o ON o.id=b.org_id AND o.slug=$1) +
		(SELECT count(*) FROM iam_resource_policies rp JOIN organizations o ON o.id=rp.org_id AND o.slug=$1),
		(SELECT revision FROM iam_policy_sets ps JOIN organizations o ON o.id=ps.org_id AND o.slug=$1)`, tenancy.PlatformOrgSlug).
		Scan(&secondDocuments, &secondRevision); err != nil {
		t.Fatal(err)
	}
	if secondDocuments != firstDocuments || secondRevision != firstRevision {
		t.Fatalf("second boot changed defaults from %d/%d to %d/%d", firstDocuments, firstRevision, secondDocuments, secondRevision)
	}

	var orgs int
	for _, alias := range idp.orgs {
		if alias == tenancy.PlatformOrgSlug {
			orgs++
		}
	}
	if orgs != 1 {
		t.Errorf("keycloak orgs with alias platform = %d, want 1", orgs)
	}
	if len(idp.groups) != 4 {
		t.Errorf("keycloak groups = %v, want 3", idp.groups)
	}
	org, err := svc.GetTenant(ctx, tenancy.PlatformOrgSlug)
	if err != nil {
		t.Fatal(err)
	}
	teams, err := svc.ListTeams(ctx, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(teams) != 4 {
		t.Errorf("teams = %d, want 4", len(teams))
	}
	events, err := audit.NewStore().List(ctx, database.Pool, org.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 5 {
		t.Errorf("audit events = %d, want 4 (no duplicates)", len(events))
	}
}

type failingIAMDefaultsSeeder struct {
	called           bool
	concreteResolver bool
}

func (f *failingIAMDefaultsSeeder) SeedDefaults(_ context.Context, _ db.Querier, _ string, resolver iam.ResourceResolver) (iam.ApplyResult, error) {
	f.called = true
	_, f.concreteResolver = resolver.(*iam.SQLResourceResolver)
	return iam.ApplyResult{}, errors.New("injected IAM seed failure")
}

func TestTenantCreationIAMSeedFailureRollsBackOrganization(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	seeder := &failingIAMDefaultsSeeder{}
	svc := tenancy.NewService(database, idp, tenancy.NewStore(), audit.NewStore()).WithIAMDefaultsSeeder(seeder)
	if _, _, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme"); err == nil {
		t.Fatal("tenant creation succeeded despite IAM seed failure")
	}
	if !seeder.called || !seeder.concreteResolver {
		t.Fatalf("IAM seeder call = called:%t concreteResolver:%t", seeder.called, seeder.concreteResolver)
	}
	var organizations, documents int
	if err := database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM organizations WHERE slug='acme'),
		(SELECT count(*) FROM iam_policies)`).Scan(&organizations, &documents); err != nil {
		t.Fatal(err)
	}
	if organizations != 0 || documents != 0 {
		t.Fatalf("failed bootstrap retained organizations:%d documents:%d", organizations, documents)
	}
	if len(idp.orgs) != 0 {
		t.Fatalf("interactive bootstrap did not compensate Keycloak organizations: %v", idp.orgs)
	}
}

func TestTenantCreationSeedsConcreteIAMDefaults(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	svc := tenancy.NewService(database, newFakeIdP(), tenancy.NewStore(), audit.NewStore())
	org, teams, err := svc.CreateTenant(ctx, "user-1", "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	var policies, roles, bindings, resourcePolicies, grants int
	if err := database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM iam_policies WHERE org_id=$1),
		(SELECT count(*) FROM iam_roles WHERE org_id=$1),
		(SELECT count(*) FROM iam_role_bindings WHERE org_id=$1 AND active),
		(SELECT count(*) FROM iam_resource_policies WHERE org_id=$1),
		(SELECT count(*) FROM cluster_access_grants WHERE org_id=$1)`, org.ID).
		Scan(&policies, &roles, &bindings, &resourcePolicies, &grants); err != nil {
		t.Fatal(err)
	}
	if policies != 36 || roles != 4 || bindings != 4 || resourcePolicies != 2 || grants != 0 {
		t.Fatalf("IAM defaults = policies:%d roles:%d bindings:%d resourcePolicies:%d grants:%d, want 36/4/4/2/0", policies, roles, bindings, resourcePolicies, grants)
	}
	teamIDs := map[string]string{}
	for _, team := range teams {
		teamIDs[team.Name] = team.ID
	}
	for role, team := range map[string]string{"admin": "org-admins", "operator": "platform-team", "editor": "developers", "viewer": "viewers"} {
		var storedTeamID string
		if err := database.Pool.QueryRow(ctx, `SELECT bt.team_id FROM iam_role_bindings b
			JOIN iam_roles r ON r.org_id=b.org_id AND r.name=$2
			JOIN iam_role_binding_versions v ON v.org_id=b.org_id AND v.binding_id=b.id AND v.version=b.active_version AND v.role_id=r.id
			JOIN iam_role_binding_version_teams bt ON bt.org_id=b.org_id AND bt.binding_id=b.id AND bt.binding_version=b.active_version
			WHERE b.org_id=$1`, org.ID, role).Scan(&storedTeamID); err != nil {
			t.Fatalf("load %s binding: %v", role, err)
		}
		if storedTeamID != teamIDs[team] {
			t.Errorf("%s binding team ID = %q, want stable %s team %q", role, storedTeamID, team, teamIDs[team])
		}
	}
}

// TestSeedPlatformOrgClusterRegistration proves a cluster registers under the
// seeded platform org exactly like any tenant org (scope item 1: no
// clusterregistry/agentgateway changes needed).
func TestSeedPlatformOrgClusterRegistration(t *testing.T) {
	database := setupDB(t)
	ctx := context.Background()
	idp := newFakeIdP()
	svc := tenancy.NewService(database, idp, tenancy.NewStore(), audit.NewStore())
	if err := svc.SeedPlatformOrg(ctx); err != nil {
		t.Fatalf("seed: %v", err)
	}
	org, err := svc.GetTenant(ctx, tenancy.PlatformOrgSlug)
	if err != nil {
		t.Fatal(err)
	}

	registry := clusterregistry.NewService(database, nil, clusterregistry.NewStore(), audit.NewStore(), 0, false)
	cluster, err := registry.CreateCluster(ctx, "system:seed", org.ID, "7kgroup-platform", nil)
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	if cluster.OrgID != org.ID {
		t.Errorf("cluster.OrgID = %q, want %q", cluster.OrgID, org.ID)
	}
	plaintext, tok, err := registry.IssueToken(ctx, "system:seed", cluster.ID)
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	if plaintext == "" || tok.ClusterID != cluster.ID {
		t.Errorf("token = %+v", tok)
	}
	got, err := registry.PeekRegistrationToken(ctx, plaintext)
	if err != nil {
		t.Fatalf("PeekRegistrationToken: %v", err)
	}
	if got.ID != cluster.ID {
		t.Errorf("peeked cluster = %q, want %q", got.ID, cluster.ID)
	}
}
