//go:build integration

package inventory

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/cache"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/secretstores"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
)

type countingSemanticAuthorizer struct {
	inner   authz.SemanticAuthorizer
	checks  int
	batches int
}

func (a *countingSemanticAuthorizer) Check(ctx context.Context, request authz.CheckRequest) (bool, error) {
	a.checks++
	return a.inner.Check(ctx, request)
}
func (a *countingSemanticAuthorizer) BatchCheck(ctx context.Context, request authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
	a.batches++
	return a.inner.BatchCheck(ctx, request)
}

type semanticInventoryModelFixture struct {
	database     *db.DB
	service      *SemanticService
	secrets      *secretstores.SemanticService
	authorizer   authz.SemanticAuthorizer
	counting     *countingSemanticAuthorizer
	invalidating *authz.InvalidatingStore
}

func newSemanticInventoryModelFixture(t *testing.T) *semanticInventoryModelFixture {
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
	for _, orgID := range []string{"org:acme", "org:other"} {
		slug := strings.TrimPrefix(orgID, "org:")
		if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES($1,$2,$3,$4)`, orgID, slug, slug, "kc-"+slug); err != nil {
			t.Fatal(err)
		}
		if _, err := database.Pool.Exec(ctx, `INSERT INTO clusters(id,org_id,name,state) VALUES($1,$2,'cluster','active')`, "cluster-"+slug, orgID); err != nil {
			t.Fatal(err)
		}
		var roleID string
		if err := database.Pool.QueryRow(ctx, `INSERT INTO roles(org_id,name,display_name) VALUES($1,'legacy','Legacy') RETURNING id`, orgID).Scan(&roleID); err != nil {
			t.Fatal(err)
		}
		for _, team := range []string{"org-admins", "platform-team", "developers", "viewers"} {
			if _, err := database.Pool.Exec(ctx, `INSERT INTO teams(org_id,name,role_id,keycloak_group_path) VALUES($1,$2,$3,$4)`, orgID, team, roleID, "tenant-"+slug+"/"+team); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, userID := range []string{"viewer", "admin", "exact-user"} {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO users(id) VALUES($1)`, userID); err != nil {
			t.Fatal(err)
		}
		for _, orgID := range []string{"org:acme", "org:other"} {
			if _, err := database.Pool.Exec(ctx, `INSERT INTO organization_members(org_id,user_id) VALUES($1,$2)`, orgID, userID); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, orgID := range []string{"org:acme", "org:other"} {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO team_memberships(org_id,team_id,user_id)
			SELECT $1,t.id,'viewer' FROM teams t WHERE t.org_id=$1 AND t.name='viewers'`, orgID); err != nil {
			t.Fatal(err)
		}
		if _, err := database.Pool.Exec(ctx, `INSERT INTO team_memberships(org_id,team_id,user_id)
			SELECT $1,t.id,'admin' FROM teams t WHERE t.org_id=$1 AND t.name='org-admins'`, orgID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO resource_instances(id,org_id,cluster_id,catalog_item_id,version,spec,created_at) VALUES
		('instance-a','org:acme','cluster-acme','core/widget','v1','{}','2024-01-02T00:00:00Z'),
		('instance-b','org:acme','cluster-acme','core/widget','v1','{}','2024-01-01T00:00:00Z'),
		('instance-c','org:other','cluster-other','core/widget','v1','{}','2024-01-01T00:00:00Z');
		INSERT INTO secret_stores(id,org_id,name,scope,targets,provider) VALUES
		('secretstore:store-a','org:acme','store-a','cluster','{"clusterIds":["cluster-acme"]}','{}')`); err != nil {
		t.Fatal(err)
	}
	iamStore := iam.NewStore(database)
	for _, orgID := range []string{"org:acme", "org:other"} {
		resolver, err := iam.NewSQLResourceResolver(database.Pool, iam.DefaultResolverLimits())
		if err != nil {
			t.Fatal(err)
		}
		seed, err := iamStore.SeedDefaultsAtomic(ctx, orgID, resolver)
		if err != nil {
			t.Fatal(err)
		}
		if orgID != "org:acme" {
			continue
		}
		exactA, _ := iam.NewIRN(orgID, "resource_instance", "instance-a")
		exactB, _ := iam.NewIRN(orgID, "resource_instance", "instance-b")
		bundle := iam.Bundle{
			Policies: []iam.Policy{
				{DocumentMeta: iam.DocumentMeta{OrgID: orgID, Name: "exact-b-reader"}, Statements: []iam.Statement{{Sid: "read-b", Effect: iam.EffectAllow, Actions: []string{"resource_instances.read"}, Resources: []string{exactB.String()}}}},
				{DocumentMeta: iam.DocumentMeta{OrgID: orgID, Name: "deny-a-viewer"}, Statements: []iam.Statement{{Sid: "deny-a", Effect: iam.EffectDeny, Actions: []string{"resource_instances.read"}, Resources: []string{exactA.String()}}}},
			},
			Roles: []iam.Role{
				{DocumentMeta: iam.DocumentMeta{OrgID: orgID, Name: "exact-b-reader"}, PolicyRefs: []string{"exact-b-reader"}},
				{DocumentMeta: iam.DocumentMeta{OrgID: orgID, Name: "deny-a-viewer"}, PolicyRefs: []string{"deny-a-viewer"}},
			},
			RoleBindings: []iam.RoleBinding{
				{DocumentMeta: iam.DocumentMeta{OrgID: orgID, Name: "exact-b-user"}, RoleRef: "exact-b-reader", Subjects: []iam.Subject{{Kind: iam.SubjectUser, Name: "exact-user"}}},
				{DocumentMeta: iam.DocumentMeta{OrgID: orgID, Name: "deny-a-team"}, RoleRef: "deny-a-viewer", Subjects: []iam.Subject{{Kind: iam.SubjectTeam, Name: "viewers"}}},
			},
		}
		if _, err := iamStore.ApplyBundle(ctx, bundle, iam.ApplyOptions{ExpectedRevision: seed.Revision, Actor: "qa", Source: "inventory-semantic", Resolver: resolver}); err != nil {
			t.Fatal(err)
		}
	}
	endpoint, err := testutil.SharedOpenFGA(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	if !strings.HasPrefix(endpoint, "http") {
		endpoint = "http://" + endpoint
	}
	fga, err := authz.NewOpenFGAStoreV2(ctx, endpoint, fmt.Sprintf("semantic-inventory-%d", time.Now().UnixNano()))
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
	for _, orgID := range []string{"org:acme", "org:other"} {
		if err := projectSemanticInventoryOrganization(ctx, database, invalidating, orgID); err != nil {
			t.Fatal(err)
		}
	}
	resolver, err := authz.NewOrganizationStoreResolver(fga)
	if err != nil {
		t.Fatal(err)
	}
	direct, err := authz.NewDirectSemanticAuthorizer(resolver)
	if err != nil {
		t.Fatal(err)
	}
	counting := &countingSemanticAuthorizer{inner: direct}
	cached := authz.NewCachedSemanticAuthorizer(counting, redisCache, "redis", time.Minute)
	semantic := authz.NewRegistryFreshCheckAuthorizer(cached, counting)
	service, err := NewSemanticService(NewService(database, NewStore(), nil, nil), semantic)
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := secretstores.NewSemanticService(secretstores.NewService(database, secretstores.NewStore(), nil, nil, nil, nil), semantic)
	if err != nil {
		t.Fatal(err)
	}
	return &semanticInventoryModelFixture{database: database, service: service, secrets: secrets, authorizer: semantic, counting: counting, invalidating: invalidating}
}

func projectSemanticInventoryOrganization(ctx context.Context, database *db.DB, writer *authz.InvalidatingStore, orgID string) error {
	snapshot, err := iam.NewStore(database).LoadOrganizationSnapshot(ctx, orgID)
	if err != nil {
		return err
	}
	resolver, err := iam.NewSQLResourceResolver(database.Pool, iam.DefaultResolverLimits())
	if err != nil {
		return err
	}
	compiler, err := iam.NewCompiler(iam.DefaultCompilerLimits())
	if err != nil {
		return err
	}
	compiled, err := compiler.Compile(ctx, snapshot, resolver)
	if err != nil {
		return err
	}
	tuples := append([]authz.Tuple(nil), compiled.Relationships...)
	rows, err := database.Pool.Query(ctx, `SELECT user_id,team_id FROM team_memberships WHERE org_id=$1`, orgID)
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
	tuples = authz.CanonicalTuples(tuples)
	for start := 0; start < len(tuples); start += 50 {
		end := min(start+50, len(tuples))
		if err := writer.WriteTuplesForOrganization(ctx, authz.OrgID(orgID), tuples[start:end]); err != nil {
			return err
		}
	}
	return rows.Err()
}

func TestSemanticInventoryRealModelCacheIsolationAndFreshSensitiveRevocation(t *testing.T) {
	fixture := newSemanticInventoryModelFixture(t)
	ctx := context.Background()
	exact := authz.Subject{OrgID: "org:acme", UserID: "exact-user"}
	if _, err := fixture.service.Get(ctx, exact, "org:acme", "instance-b"); err != nil {
		t.Fatalf("direct exact-user read: %v", err)
	}
	if _, err := fixture.service.Get(ctx, exact, "org:acme", "instance-a"); !errors.Is(err, ErrInstanceNotFound) {
		t.Fatalf("exact-user read of ungranted instance = %v", err)
	}
	viewer := authz.Subject{OrgID: "org:acme", UserID: "viewer"}
	first, err := fixture.service.List(ctx, viewer, "org:acme", SemanticListOptions{Limit: 1})
	if err != nil || len(first.Instances) != 0 || first.NextCursor == "" {
		t.Fatalf("explicit-deny first page = %+v, %v", first, err)
	}
	second, err := fixture.service.List(ctx, viewer, "org:acme", SemanticListOptions{Limit: 1, Cursor: first.NextCursor})
	if err != nil || len(second.Instances) != 1 || second.Instances[0].ID != "instance-b" {
		t.Fatalf("allowed team page = %+v, %v", second, err)
	}
	if fixture.counting.batches < 2 {
		t.Fatalf("real BatchCheck pages = %d, want at least 2", fixture.counting.batches)
	}
	if _, err := fixture.service.Get(ctx, viewer, "org:acme", "instance-b"); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.Get(ctx, viewer, "org:acme", "instance-b"); err != nil {
		t.Fatal(err)
	}
	otherViewer := authz.Subject{OrgID: "org:other", UserID: "viewer"}
	if _, err := fixture.service.Get(ctx, otherViewer, "org:other", "instance-c"); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.Get(ctx, otherViewer, "org:other", "instance-c"); err != nil {
		t.Fatal(err)
	}
	before := fixture.counting.checks
	if err := fixture.invalidating.WriteTuplesForOrganization(ctx, "org:acme", []authz.Tuple{{User: "user:viewer", Relation: authz.RelationMember, Object: "team:does-not-exist"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.Get(ctx, otherViewer, "org:other", "instance-c"); err != nil {
		t.Fatal(err)
	}
	if fixture.counting.checks != before {
		t.Fatalf("org A invalidation flushed org B cache: checks %d -> %d", before, fixture.counting.checks)
	}
	if _, err := fixture.service.Get(ctx, viewer, "org:acme", "instance-b"); err != nil {
		t.Fatal(err)
	}
	if fixture.counting.checks != before+1 {
		t.Fatalf("org A invalidation did not refresh org A: checks %d -> %d", before, fixture.counting.checks)
	}
	admin := authz.Subject{OrgID: "org:acme", UserID: "admin"}
	if _, err := fixture.secrets.CheckStore(ctx, admin, "org:acme", "store-a", "secret_stores.manage"); err != nil {
		t.Fatalf("sensitive secret-store manage before revocation: %v", err)
	}
	var teamID string
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT id FROM teams WHERE org_id='org:acme' AND name='org-admins'`).Scan(&teamID); err != nil {
		t.Fatal(err)
	}
	if err := fixture.invalidating.DeleteTuplesForOrganization(ctx, "org:acme", []authz.Tuple{{User: "team:" + teamID + "#member", Relation: "allow_secret_stores_manage", Object: "organization:acme"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.secrets.CheckStore(ctx, admin, "org:acme", "store-a", "secret_stores.manage"); !errors.Is(err, secretstores.ErrNotFound) {
		t.Fatalf("sensitive manage after revocation = %v, want immediate denial", err)
	}
}
