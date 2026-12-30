//go:build integration

package catalog

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/cache"
	"github.com/7K-Inari/inari-server/internal/capabilities"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/7K-Inari/inari-server/internal/types"
)

type semanticRuntimeFixture struct {
	database   *db.DB
	iamStore   *iam.Store
	projector  *iam.Projector
	fga        *authz.OpenFGAStore
	serviceA   *SemanticService
	serviceB   *SemanticService
	orgs       []string
	teamIDs    map[string]map[string]string
	projection map[string][]authz.ResourceRef
}

func newSemanticRuntimeFixture(t *testing.T) *semanticRuntimeFixture {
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
	fixture := &semanticRuntimeFixture{database: database, iamStore: iam.NewStore(database), orgs: []string{"org:org-a", "org:org-b"}, teamIDs: map[string]map[string]string{}, projection: map[string][]authz.ResourceRef{}}
	for _, orgID := range fixture.orgs {
		token := strings.TrimPrefix(orgID, "org:")
		if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES ($1,$2,$3,$4)`, orgID, token, token, "kc-"+token); err != nil {
			t.Fatal(err)
		}
		var legacyRole string
		if err := database.Pool.QueryRow(ctx, `INSERT INTO roles(org_id,name,display_name) VALUES ($1,'legacy','Legacy') RETURNING id`, orgID).Scan(&legacyRole); err != nil {
			t.Fatal(err)
		}
		fixture.teamIDs[orgID] = map[string]string{}
		for _, team := range []string{"org-admins", "platform-team", "developers", "viewers"} {
			var id string
			if err := database.Pool.QueryRow(ctx, `INSERT INTO teams(org_id,name,role_id,keycloak_group_path) VALUES ($1,$2,$3,$4) RETURNING id`, orgID, team, legacyRole, "/"+token+"/"+team).Scan(&id); err != nil {
				t.Fatal(err)
			}
			fixture.teamIDs[orgID][team] = id
		}
	}
	for _, userID := range []string{"user-a", "user-b"} {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO users(id) VALUES ($1)`, userID); err != nil {
			t.Fatal(err)
		}
		for _, orgID := range fixture.orgs {
			if _, err := database.Pool.Exec(ctx, `INSERT INTO organization_members(org_id,user_id) VALUES ($1,$2)`, orgID, userID); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, orgID := range fixture.orgs {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO team_memberships(org_id,team_id,user_id) VALUES ($1,$2,'user-b')`, orgID, fixture.teamIDs[orgID]["viewers"]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO clusters(id,org_id,name,state) VALUES
		('cluster-a','org:org-a','a','active'),('cluster-a2','org:org-a','a2','active'),('cluster-b','org:org-b','b','active')`); err != nil {
		t.Fatal(err)
	}
	resolver, err := iam.NewSQLResourceResolver(database.Pool, iam.DefaultResolverLimits())
	if err != nil {
		t.Fatal(err)
	}
	for _, orgID := range fixture.orgs {
		if _, err := fixture.iamStore.SeedDefaultsAtomic(ctx, orgID, resolver); err != nil {
			t.Fatal(err)
		}
	}

	endpoint, err := testutil.SharedOpenFGA(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	if !strings.HasPrefix(endpoint, "http://") && !strings.HasPrefix(endpoint, "https://") {
		endpoint = "http://" + endpoint
	}
	storeName := fmt.Sprintf("catalog-semantic-%d", time.Now().UnixNano())
	fixture.fga, err = authz.NewOpenFGAStoreV2(ctx, endpoint, storeName)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := iam.NewProjectionOpenFGAReader(ctx, endpoint, storeName)
	if err != nil {
		t.Fatal(err)
	}
	redisEndpoint, err := testutil.SharedRedis(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	cacheA, err := cache.NewRedis("redis://" + redisEndpoint + "/12")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cacheA.Close(context.Background()) })
	cacheB, err := cache.NewRedis("redis://" + redisEndpoint + "/12")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cacheB.Close(context.Background()) })
	storeResolverA, err := authz.NewOrganizationStoreResolver(fixture.fga)
	if err != nil {
		t.Fatal(err)
	}
	directA, err := authz.NewDirectSemanticAuthorizer(storeResolverA)
	if err != nil {
		t.Fatal(err)
	}
	existingB, err := authz.OpenExistingOpenFGAStoreV2(ctx, endpoint, storeName)
	if err != nil {
		t.Fatal(err)
	}
	storeResolverB, err := authz.NewOrganizationStoreResolver(existingB)
	if err != nil {
		t.Fatal(err)
	}
	directB, err := authz.NewDirectSemanticAuthorizer(storeResolverB)
	if err != nil {
		t.Fatal(err)
	}
	cachedA := authz.NewCachedSemanticAuthorizer(directA, cacheA, "redis", time.Minute)
	cachedB := authz.NewCachedSemanticAuthorizer(directB, cacheB, "redis", time.Minute)
	writer, err := iam.NewScopedProjectionWriter(authz.NewInvalidatingStore(fixture.fga, cacheA, "redis"))
	if err != nil {
		t.Fatal(err)
	}
	compiler, err := iam.NewCompiler(iam.DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	options := iam.DefaultProjectionOptions()
	options.Owner = "catalog-semantic-test"
	fixture.projector, err = iam.NewProjector(database, compiler, writer, reader, options)
	if err != nil {
		t.Fatal(err)
	}
	publication, err := NewOpenFGAPublicationChecker(fixture.fga)
	if err != nil {
		t.Fatal(err)
	}
	legacy := NewService(database, NewStore(), nil, audit.NewStore(), nil)
	fixture.serviceA, err = NewSemanticService(legacy, capabilities.NewStore(), cachedA, publication)
	if err != nil {
		t.Fatal(err)
	}
	fixture.serviceB, err = NewSemanticService(legacy, capabilities.NewStore(), cachedB, publication)
	if err != nil {
		t.Fatal(err)
	}
	return fixture
}

func (f *semanticRuntimeFixture) revision(t *testing.T, orgID string) int64 {
	t.Helper()
	var revision int64
	if err := f.database.Pool.QueryRow(context.Background(), `SELECT revision FROM iam_policy_sets WHERE org_id=$1`, orgID).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	return revision
}

func (f *semanticRuntimeFixture) apply(t *testing.T, orgID string, bundle iam.Bundle) {
	t.Helper()
	resolver, err := iam.NewSQLResourceResolver(f.database.Pool, iam.DefaultResolverLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.iamStore.ApplyBundle(context.Background(), bundle, iam.ApplyOptions{ExpectedRevision: f.revision(t, orgID), Actor: "catalog-semantic-test", Resolver: resolver}); err != nil {
		t.Fatal(err)
	}
}

func (f *semanticRuntimeFixture) applyPlatform(t *testing.T, orgID string, policy iam.ResourcePolicy) {
	t.Helper()
	resolver, err := iam.NewSQLResourceResolver(f.database.Pool, iam.DefaultResolverLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.iamStore.ApplyPlatformResourcePolicy(context.Background(), policy, iam.ApplyOptions{ExpectedRevision: f.revision(t, orgID), Actor: "curator", Resolver: resolver}); err != nil {
		t.Fatal(err)
	}
}

func (f *semanticRuntimeFixture) reconcile(t *testing.T, orgID string) {
	t.Helper()
	if _, err := f.projector.ReconcileOrganization(context.Background(), orgID); err != nil {
		t.Fatal(err)
	}
}

func (f *semanticRuntimeFixture) orgSnapshot(t *testing.T, orgID string) []authz.Tuple {
	t.Helper()
	tuples, err := f.fga.ReadAllTuples(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	token := strings.TrimPrefix(orgID, "org:")
	teams := map[string]bool{}
	for _, id := range f.teamIDs[orgID] {
		teams["team:"+id] = true
	}
	scopes := map[string]bool{}
	for _, ref := range f.projection[orgID] {
		if len(ref.ID) > 43 {
			scopes["catalog_item:"+ref.ID[:len(ref.ID)-43]] = true
		}
	}
	var out []authz.Tuple
	for _, tuple := range tuples {
		organization := tuple.Object == "organization:"+token || tuple.User == "organization:"+token
		team := teams[tuple.Object] || teams[strings.TrimSuffix(tuple.User, "#member")]
		cluster := strings.HasPrefix(tuple.Object, "cluster:") || strings.HasPrefix(tuple.User, "cluster:")
		projected := false
		for scope := range scopes {
			if strings.HasPrefix(tuple.Object, scope) {
				projected = true
				break
			}
		}
		if organization || team || projected || cluster && strings.Contains(tuple.Object+tuple.User, token) {
			out = append(out, tuple)
		}
	}
	return authz.CanonicalTuples(out)
}

func TestSemanticRuntimePublicationIdentityDiscoveryAndRedisIsolation(t *testing.T) {
	ctx := context.Background()
	fixture := newSemanticRuntimeFixture(t)
	orgA, orgB := fixture.orgs[0], fixture.orgs[1]
	if _, err := fixture.database.Pool.Exec(ctx, `INSERT INTO catalog_items(id,org_id,source,name,snapshot_present) VALUES
		('global/shared',NULL,'platform','shared',TRUE),
		('component:owned','org:org-a','curated','same-name',TRUE),
		('component:other','org:org-b','curated','same-name',TRUE)`); err != nil {
		t.Fatal(err)
	}
	globalIRN, err := iam.NewIRN(orgA, "catalog_item", "global/shared")
	if err != nil {
		t.Fatal(err)
	}
	fixture.apply(t, orgA, iam.Bundle{
		Policies:     []iam.Policy{{DocumentMeta: iam.DocumentMeta{OrgID: orgA, Name: "direct-global-read"}, Statements: []iam.Statement{{Sid: "Read", Effect: iam.EffectAllow, Actions: []string{"catalog.items.read"}, Resources: []string{globalIRN.String()}}}}},
		Roles:        []iam.Role{{DocumentMeta: iam.DocumentMeta{OrgID: orgA, Name: "direct-global-role"}, PolicyRefs: []string{"direct-global-read", "organization-read"}}},
		RoleBindings: []iam.RoleBinding{{DocumentMeta: iam.DocumentMeta{OrgID: orgA, Name: "direct-global-binding"}, RoleRef: "direct-global-role", Subjects: []iam.Subject{{Kind: iam.SubjectUser, Name: "user-a"}}}},
	})
	for _, orgID := range fixture.orgs {
		fixture.applyPlatform(t, orgID, iam.ResourcePolicy{DocumentMeta: iam.DocumentMeta{OrgID: orgID, Name: "global-catalog-publication"}, Statements: []iam.ResourcePolicyStatement{{Sid: "Publish", Effect: iam.EffectAllow, Action: "catalog.items.publish", Resources: []string{iam.NewWholeTypeIRN(orgID, "catalog_item")}}}})
		globalRef, err := iam.ProjectionResourceRef(orgID, "catalog_item", "global/shared", iam.OwnershipPlatform)
		if err != nil {
			t.Fatal(err)
		}
		fixture.projection[orgID] = append(fixture.projection[orgID], globalRef)
		fixture.reconcile(t, orgID)
	}
	subjectA := authz.Subject{OrgID: authz.OrgID(orgA), UserID: "user-a"}
	teamA := authz.Subject{OrgID: authz.OrgID(orgA), UserID: "user-b"}
	teamB := authz.Subject{OrgID: authz.OrgID(orgB), UserID: "user-b"}
	if _, err := fixture.serviceA.GetItem(ctx, subjectA, orgA, "", "global/shared"); err != nil {
		t.Fatalf("direct-user global read: %v", err)
	}
	if _, err := fixture.serviceA.GetItem(ctx, teamA, orgA, "", "global/shared"); err != nil {
		t.Fatalf("team global read: %v", err)
	}
	if _, err := fixture.serviceB.GetItem(ctx, teamB, orgB, "", "global/shared"); err != nil {
		t.Fatalf("org B team global read: %v", err)
	}
	if _, err := fixture.serviceA.GetItem(ctx, teamA, orgA, "", "component:owned"); err != nil {
		t.Fatalf("org-owned team read: %v", err)
	}
	if _, err := fixture.serviceA.GetItem(ctx, teamA, orgA, "", "component:other"); !errors.Is(err, ErrItemNotFound) {
		t.Fatalf("same-name cross-org read error = %v, want ErrItemNotFound", err)
	}
	beforeB := fixture.orgSnapshot(t, orgB)

	fixture.apply(t, orgA, iam.Bundle{
		Policies: []iam.Policy{{
			DocumentMeta: iam.DocumentMeta{OrgID: orgA, Name: "direct-global-read"},
			Statements: []iam.Statement{{
				Sid: "Read", Effect: iam.EffectDeny, Actions: []string{"catalog.items.read"}, Resources: []string{globalIRN.String()},
			}},
		}},
	})
	fixture.reconcile(t, orgA)
	if _, err := fixture.serviceA.GetItem(ctx, subjectA, orgA, "", "global/shared"); !errors.Is(err, ErrItemNotFound) {
		t.Fatalf("explicit deny error = %v, want ErrItemNotFound", err)
	}
	if _, err := fixture.serviceA.GetItem(ctx, teamA, orgA, "", "global/shared"); err != nil {
		t.Fatalf("direct-user deny affected independent team allow: %v", err)
	}
	if _, err := fixture.serviceB.GetItem(ctx, teamB, orgB, "", "global/shared"); err != nil {
		t.Fatalf("org A deny changed org B cached decision: %v", err)
	}
	if after := fixture.orgSnapshot(t, orgB); !reflect.DeepEqual(beforeB, after) {
		t.Fatalf("org A deny changed org B tuples:\nbefore=%+v\nafter=%+v", beforeB, after)
	}

	fixture.apply(t, orgA, iam.Bundle{
		Policies: []iam.Policy{{
			DocumentMeta: iam.DocumentMeta{OrgID: orgA, Name: "direct-global-read"},
			Statements: []iam.Statement{{
				Sid: "Read", Effect: iam.EffectAllow, Actions: []string{"catalog.items.read"}, Resources: []string{globalIRN.String()},
			}},
		}},
	})
	fixture.reconcile(t, orgA)
	if _, err := fixture.serviceA.GetItem(ctx, subjectA, orgA, "", "global/shared"); err != nil {
		t.Fatalf("allow restoration: %v", err)
	}
	if _, err := fixture.iamStore.DeleteRoleBinding(ctx, orgA, "direct-global-binding", fixture.revision(t, orgA)); err != nil {
		t.Fatal(err)
	}
	fixture.reconcile(t, orgA)
	if _, err := fixture.serviceA.authorizeExactCandidate(ctx, subjectA, orgA, "", "global/shared", "catalog_item", "catalog.items.read"); !errors.Is(err, ErrItemNotFound) {
		t.Fatalf("direct-user revocation error = %v, want ErrItemNotFound", err)
	}
	if after := fixture.orgSnapshot(t, orgB); !reflect.DeepEqual(beforeB, after) {
		t.Fatalf("org A revocation changed org B tuples")
	}

	if _, err := fixture.database.Pool.Exec(ctx, `INSERT INTO catalog_items(id,source,name,snapshot_present) VALUES('global/future','platform','future',TRUE)`); err != nil {
		t.Fatal(err)
	}
	for _, orgID := range fixture.orgs {
		fixture.reconcile(t, orgID)
	}
	page, err := fixture.serviceA.ListVisible(ctx, teamA, orgA, types.CatalogListOptions{Limit: 100})
	if err != nil || !semanticPageContains(page, "global/future") {
		t.Fatalf("future whole-type catalog match = %+v, %v", page, err)
	}
	if _, err := fixture.database.Pool.Exec(ctx, `UPDATE catalog_items SET snapshot_present=FALSE WHERE id='global/future'`); err != nil {
		t.Fatal(err)
	}
	fixture.reconcile(t, orgA)
	page, err = fixture.serviceA.ListVisible(ctx, teamA, orgA, types.CatalogListOptions{Limit: 100})
	if err != nil || semanticPageContains(page, "global/future") {
		t.Fatalf("retracted catalog snapshot remains: %+v, %v", page, err)
	}

	capabilityStore := capabilities.NewStore()
	capability := types.CapabilityItem{Kind: types.CapabilityKindCRD, Name: "widgets", Group: "acme.io", Version: "v1"}
	if err := capabilityStore.Upsert(ctx, fixture.database.Pool, "cluster-a", capability); err != nil {
		t.Fatal(err)
	}
	fixture.reconcile(t, orgA)
	page, err = fixture.serviceA.ListVisible(ctx, teamA, orgA, types.CatalogListOptions{Limit: 100, ClusterID: "cluster-a"})
	if err != nil || !semanticPageContains(page, "discovered:cluster-a:crd/widgets.acme.io") {
		t.Fatalf("future discovered match = %+v, %v", page, err)
	}
	if changed, err := capabilityStore.SoftDelete(ctx, fixture.database.Pool, "cluster-a", capability); err != nil || !changed {
		t.Fatalf("capability retraction = %t, %v", changed, err)
	}
	fixture.reconcile(t, orgA)
	page, err = fixture.serviceA.ListVisible(ctx, teamA, orgA, types.CatalogListOptions{Limit: 100, ClusterID: "cluster-a"})
	if err != nil || semanticPageContains(page, "discovered:cluster-a:crd/widgets.acme.io") {
		t.Fatalf("retracted discovery remains: %+v, %v", page, err)
	}

	if _, err := fixture.database.Pool.Exec(ctx, `INSERT INTO catalog_items(id,source,name,snapshot_present) VALUES('global/exact','platform','exact',TRUE)`); err != nil {
		t.Fatal(err)
	}
	exactIRN, err := iam.NewIRN(orgA, "catalog_item", "global/exact")
	if err != nil {
		t.Fatal(err)
	}
	statements := []iam.ResourcePolicyStatement{
		{Sid: "DenyOrganization", Effect: iam.EffectDeny, Action: "catalog.items.publish", Resources: []string{exactIRN.String()}},
		{Sid: "AllowClusterA", Effect: iam.EffectAllow, Action: "catalog.items.publish", Resources: []string{exactIRN.String()}, ClusterIDs: []string{"cluster-a"}},
	}
	fixture.apply(t, orgA, iam.Bundle{ResourcePolicies: []iam.ResourcePolicy{{DocumentMeta: iam.DocumentMeta{OrgID: orgA, Name: "exact-cluster-org"}, Statements: statements}}})
	fixture.applyPlatform(t, orgA, iam.ResourcePolicy{DocumentMeta: iam.DocumentMeta{OrgID: orgA, Name: "exact-cluster-platform"}, Statements: statements})
	exactRef, err := iam.ProjectionResourceRef(orgA, "catalog_item", "global/exact", iam.OwnershipPlatform)
	if err != nil {
		t.Fatal(err)
	}
	fixture.projection[orgA] = append(fixture.projection[orgA], exactRef)
	fixture.reconcile(t, orgA)
	for _, test := range []struct {
		cluster string
		want    bool
	}{{cluster: "", want: false}, {cluster: "cluster-a", want: true}, {cluster: "cluster-a2", want: false}} {
		page, err = fixture.serviceA.ListVisible(ctx, teamA, orgA, types.CatalogListOptions{Limit: 100, ClusterID: test.cluster})
		if err != nil {
			t.Fatal(err)
		}
		if got := semanticPageContains(page, "global/exact"); got != test.want {
			t.Fatalf("exact publication cluster %q = %t, want %t (page %+v)", test.cluster, got, test.want, page)
		}
	}
}

func semanticPageContains(page *SemanticListPage, id string) bool {
	if page == nil {
		return false
	}
	for _, item := range page.Items {
		if item.ID == id {
			return true
		}
	}
	return false
}
