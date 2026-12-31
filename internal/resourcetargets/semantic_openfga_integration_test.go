//go:build integration

package resourcetargets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/cache"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/orgauth"
	"github.com/7K-Inari/inari-server/internal/testutil"
)

type semanticTargetModelFixture struct {
	service      *Service
	database     *db.DB
	fga          *authz.OpenFGAStore
	invalidating *authz.InvalidatingStore
	orgID        string
	existingID   string
}

func newSemanticTargetModelFixture(t *testing.T) *semanticTargetModelFixture {
	t.Helper()
	legacy, database, _, _, _ := serviceFixture(t)
	ctx := context.Background()
	orgID := "org:store"

	var roleID string
	if err := database.Pool.QueryRow(ctx, `SELECT id FROM roles WHERE org_id=$1 ORDER BY id LIMIT 1`, orgID).Scan(&roleID); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"org-admins", "platform-team", "viewers", "target-admins"} {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO teams(org_id,name,role_id,keycloak_group_path) VALUES ($1,$2,$3,$4)`, orgID, name, roleID, "tenant-store/"+name); err != nil {
			t.Fatal(err)
		}
	}
	for _, userID := range []string{"whole-admin", "exact-admin", "deploy-only", "org-admin-only"} {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO users(id) VALUES ($1)`, userID); err != nil {
			t.Fatal(err)
		}
		if _, err := database.Pool.Exec(ctx, `INSERT INTO organization_members(org_id,user_id) VALUES ($1,$2)`, orgID, userID); err != nil {
			t.Fatal(err)
		}
	}
	var targetAdminTeamID string
	if err := database.Pool.QueryRow(ctx, `SELECT id FROM teams WHERE org_id=$1 AND name='target-admins'`, orgID).Scan(&targetAdminTeamID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO team_memberships(org_id,team_id,user_id) VALUES ($1,$2,'whole-admin')`, orgID, targetAdminTeamID); err != nil {
		t.Fatal(err)
	}
	existing := &Target{ID: "target-existing", OrgID: orgID, Name: "existing", ResourceRef: TargetResourceRef{Kind: ResourceKindCluster, ID: "cluster:store"}, Capabilities: []string{CapabilityMonitoringGrafana},
		Config: json.RawMessage(strings.Replace(string(validGrafanaConfig()), "team-1", teamIDForName(t, database, orgID, "developers"), 1)), Enabled: true, Revision: 1}
	if err := legacy.store.Create(ctx, database.Pool, existing); err != nil {
		t.Fatal(err)
	}

	iamStore := iam.NewStore(database)
	resolver, err := iam.NewSQLResourceResolver(database.Pool, iam.DefaultResolverLimits())
	if err != nil {
		t.Fatal(err)
	}
	seed, err := iamStore.SeedDefaultsAtomic(ctx, orgID, resolver)
	if err != nil {
		t.Fatalf("seed IAM defaults: %v", err)
	}
	exactIRN, err := iam.NewIRN(orgID, "resource_target", existing.ID)
	if err != nil {
		t.Fatal(err)
	}
	exactPolicy := iam.Policy{DocumentMeta: iam.DocumentMeta{OrgID: orgID, Name: "qa-exact-target-admin"}, Statements: []iam.Statement{{
		Sid: "exact-target", Effect: iam.EffectAllow, Actions: []string{"resource_targets.manage"}, Resources: []string{exactIRN.String()},
	}}}
	deployPolicy := iam.Policy{DocumentMeta: iam.DocumentMeta{OrgID: orgID, Name: "qa-deploy-target-only"}, Statements: []iam.Statement{{
		Sid: "deploy-target", Effect: iam.EffectAllow, Actions: []string{"resource_instances.create"}, Resources: []string{exactIRN.String()},
	}}}
	bundle := iam.Bundle{
		Policies: []iam.Policy{exactPolicy, deployPolicy},
		Roles: []iam.Role{
			{DocumentMeta: iam.DocumentMeta{OrgID: orgID, Name: "qa-exact-target-admin"}, PolicyRefs: []string{"qa-exact-target-admin"}},
			{DocumentMeta: iam.DocumentMeta{OrgID: orgID, Name: "qa-deploy-target-only"}, PolicyRefs: []string{"qa-deploy-target-only"}},
			{DocumentMeta: iam.DocumentMeta{OrgID: orgID, Name: "qa-whole-target-admin"}, PolicyRefs: []string{"resource-target-admin"}},
			{DocumentMeta: iam.DocumentMeta{OrgID: orgID, Name: "qa-org-admin-only"}, PolicyRefs: []string{"organization-admin"}},
		},
		RoleBindings: []iam.RoleBinding{
			{DocumentMeta: iam.DocumentMeta{OrgID: orgID, Name: "qa-exact-binding"}, RoleRef: "qa-exact-target-admin", Subjects: []iam.Subject{{Kind: iam.SubjectUser, Name: "exact-admin"}}},
			{DocumentMeta: iam.DocumentMeta{OrgID: orgID, Name: "qa-deploy-binding"}, RoleRef: "qa-deploy-target-only", Subjects: []iam.Subject{{Kind: iam.SubjectUser, Name: "deploy-only"}}},
			{DocumentMeta: iam.DocumentMeta{OrgID: orgID, Name: "qa-whole-binding"}, RoleRef: "qa-whole-target-admin", Subjects: []iam.Subject{{Kind: iam.SubjectTeam, Name: "target-admins"}}},
			{DocumentMeta: iam.DocumentMeta{OrgID: orgID, Name: "qa-org-admin-binding"}, RoleRef: "qa-org-admin-only", Subjects: []iam.Subject{{Kind: iam.SubjectUser, Name: "org-admin-only"}}},
		},
	}
	if _, err := iamStore.ApplyBundle(ctx, bundle, iam.ApplyOptions{ExpectedRevision: seed.Revision, Actor: "qa", Source: "semantic-target-test", Resolver: resolver}); err != nil {
		t.Fatalf("apply custom IAM roles: %v", err)
	}

	endpoint, err := testutil.SharedOpenFGA(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	if !strings.HasPrefix(endpoint, "http://") && !strings.HasPrefix(endpoint, "https://") {
		endpoint = "http://" + endpoint
	}
	storeName := fmt.Sprintf("semantic-target-%d", time.Now().UnixNano())
	fga, err := authz.NewOpenFGAStoreV2(ctx, endpoint, storeName)
	if err != nil {
		t.Fatal(err)
	}
	redisEndpoint, err := testutil.SharedRedis(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	redisCache, err := cache.NewRedis("redis://" + redisEndpoint + "/0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = redisCache.Close(context.Background()) })
	invalidating := authz.NewInvalidatingStore(fga, redisCache, "redis")
	fixture := &semanticTargetModelFixture{database: database, fga: fga, invalidating: invalidating, orgID: orgID, existingID: existing.ID}
	if err := fixture.project(ctx); err != nil {
		t.Fatal(err)
	}
	organizationResolver, err := authz.NewOrganizationStoreResolver(fga)
	if err != nil {
		t.Fatal(err)
	}
	semantic, err := authz.NewSemanticAuthorizer(organizationResolver, redisCache, "redis", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	fixture.service, err = NewSemanticService(legacy, semantic)
	if err != nil {
		t.Fatal(err)
	}
	return fixture
}

func (f *semanticTargetModelFixture) project(ctx context.Context) error {
	iamStore := iam.NewStore(f.database)
	snapshot, err := iamStore.LoadOrganizationSnapshot(ctx, f.orgID)
	if err != nil {
		return err
	}
	resolver, err := iam.NewSQLResourceResolver(f.database.Pool, iam.DefaultResolverLimits())
	if err != nil {
		return err
	}
	compiler, err := iam.NewCompiler(iam.DefaultCompilerLimits())
	if err != nil {
		return err
	}
	compilation, err := compiler.Compile(ctx, snapshot, resolver)
	if err != nil {
		return err
	}
	tuples := append([]authz.Tuple(nil), compilation.Relationships...)
	rows, err := f.database.Pool.Query(ctx, `SELECT tm.user_id,tm.team_id FROM team_memberships tm
		JOIN organization_members om ON om.org_id=tm.org_id AND om.user_id=tm.user_id AND om.removed_at IS NULL
		JOIN teams t ON t.org_id=tm.org_id AND t.id=tm.team_id AND t.deleted_at IS NULL
		WHERE tm.org_id=$1 ORDER BY tm.team_id,tm.user_id`, f.orgID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var userID, teamID string
		if err := rows.Scan(&userID, &teamID); err != nil {
			return err
		}
		tuples = append(tuples, authz.Tuple{User: "user:" + userID, Relation: authz.RelationMember, Object: "team:" + teamID})
	}
	if err := rows.Err(); err != nil {
		return err
	}
	tuples = authz.CanonicalTuples(tuples)
	for start := 0; start < len(tuples); start += 50 {
		end := min(start+50, len(tuples))
		if err := f.invalidating.WriteTuplesForOrganization(ctx, authz.OrgID(f.orgID), tuples[start:end]); err != nil {
			return err
		}
	}
	return nil
}

func TestSemanticTargetCreateMatrixAndFreshRevocation(t *testing.T) {
	fixture := newSemanticTargetModelFixture(t)
	ctx := context.Background()
	counts := func() (targets, audits, outbox int) {
		t.Helper()
		if err := fixture.database.Pool.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM resource_targets WHERE org_id=$1),
			(SELECT count(*) FROM audit_events WHERE org_id=$1),
			(SELECT count(*) FROM outbox WHERE org_id=$1)`, fixture.orgID).Scan(&targets, &audits, &outbox); err != nil {
			t.Fatal(err)
		}
		return targets, audits, outbox
	}
	createInput := CreateInput{Name: "new-target", ResourceRef: TargetResourceRef{Kind: ResourceKindCluster, ID: "cluster:store"}, Capability: CapabilityDeploymentCluster}
	beforeTargets, beforeAudits, beforeOutbox := counts()
	for _, actor := range []string{"exact-admin", "deploy-only", "org-admin-only"} {
		if _, err := fixture.service.Create(ctx, fixture.orgID, actor, createInput); !errors.Is(err, ErrTargetDenied) {
			t.Errorf("Create(%s) error = %v, want target denied", actor, err)
		}
		targets, audits, outbox := counts()
		if targets != beforeTargets || audits != beforeAudits || outbox != beforeOutbox {
			t.Errorf("denied Create(%s) changed counts to %d/%d/%d, want %d/%d/%d", actor, targets, audits, outbox, beforeTargets, beforeAudits, beforeOutbox)
		}
	}
	created, err := fixture.service.Create(ctx, fixture.orgID, "whole-admin", createInput)
	if err != nil {
		t.Fatalf("whole-type target-admin Create: %v", err)
	}
	if created.ID == "" || len(created.Grants) != 0 {
		t.Errorf("created target = %+v", created)
	}
	targets, audits, outbox := counts()
	if targets != beforeTargets+1 || audits != beforeAudits+1 || outbox != beforeOutbox+1 {
		t.Errorf("successful Create counts = %d/%d/%d, want %d/%d/%d", targets, audits, outbox, beforeTargets+1, beforeAudits+1, beforeOutbox+1)
	}

	if _, err := fixture.service.Resolve(ctx, ResolveInput{OrgID: fixture.orgID, Subject: "deploy-only", TargetID: fixture.existingID, Action: ActionProvision, Selection: json.RawMessage(`{"folder":"acme/apps","datasource":"metrics","evaluation":"central"}`)}); err != nil {
		t.Errorf("deploy-only exact-target Resolve provision: %v", err)
	}
	if _, err := fixture.service.Resolve(ctx, ResolveInput{OrgID: fixture.orgID, Subject: "whole-admin", TargetID: fixture.existingID, Action: ActionProvision, Selection: json.RawMessage(`{"folder":"acme/apps","datasource":"metrics","evaluation":"central"}`)}); !errors.Is(err, ErrTargetDenied) {
		t.Errorf("target-admin without provision Resolve error = %v, want independent denial", err)
	}
	if err := fixture.service.authorizeManage(ctx, fixture.orgID, "exact-admin", fixture.existingID); err != nil {
		t.Errorf("exact-target manage = %v", err)
	}

	// Populate an ordinary org-scoped Redis decision, then revoke only the
	// sensitive organization target-admin relation. No TTL wait is permitted.
	ordinary, err := orgauth.OrganizationCheckRequest(fixture.orgID, "whole-admin", "organization.read")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.semanticAuthz.Check(ctx, ordinary); err != nil {
		t.Fatal(err)
	}
	if err := fixture.invalidating.DeleteTuplesForOrganization(ctx, authz.OrgID(fixture.orgID), []authz.Tuple{{
		User:     "team:" + teamIDForName(t, fixture.database, fixture.orgID, "target-admins") + "#member",
		Relation: "allow_resource_targets_manage", Object: "organization:store",
	}}); err != nil {
		t.Fatal(err)
	}
	createInput.Name = "must-not-persist"
	if _, err := fixture.service.Create(ctx, fixture.orgID, "whole-admin", createInput); !errors.Is(err, ErrTargetDenied) {
		t.Fatalf("Create after sensitive revocation = %v, want immediate denial", err)
	}
	afterTargets, afterAudits, afterOutbox := counts()
	if afterTargets != targets || afterAudits != audits || afterOutbox != outbox {
		t.Errorf("revoked Create changed counts to %d/%d/%d, want %d/%d/%d", afterTargets, afterAudits, afterOutbox, targets, audits, outbox)
	}
}

func teamIDForName(t *testing.T, database *db.DB, orgID, name string) string {
	t.Helper()
	var id string
	if err := database.Pool.QueryRow(context.Background(), `SELECT id FROM teams WHERE org_id=$1 AND name=$2`, orgID, name).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}
