//go:build integration

package iam

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/cache"
	"github.com/7K-Inari/inari-server/internal/testutil"
)

func TestProjectionDesiredHashRefreshAndStaleConvergence(t *testing.T) {
	t.Parallel()
	fixture := newIAMStoreFixture(t)
	ctx := context.Background()
	orgID := fixture.orgs[0]
	lease, err := fixture.store.AcquireProjectionLock(ctx, orgID, "hash-test", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	hashes := ProjectionHashes{Document: strings.Repeat("a", 64), Selector: strings.Repeat("b", 64), Publication: strings.Repeat("c", 64)}
	if err := refreshProjectionDesired(ctx, fixture.store, lease, 0, hashes); err != nil {
		t.Fatal(err)
	}
	if err := validateProjectionDesired(ctx, fixture.store, lease, 0, hashes); err != nil {
		t.Fatal(err)
	}
	if err := fixture.store.RecordProjectionConverged(ctx, lease, 0, hashes.Document, hashes.Selector, hashes.Publication); err != nil {
		t.Fatal(err)
	}

	lease, err = fixture.store.AcquireProjectionLock(ctx, orgID, "hash-test", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.database.Pool.Exec(ctx, `UPDATE iam_policy_sets SET revision=revision+1 WHERE org_id=$1`, orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.database.Pool.Exec(ctx, `UPDATE iam_projection_status SET desired_policy_revision=1,desired_document_hash=$2 WHERE org_id=$1`, orgID, strings.Repeat("d", 64)); err != nil {
		t.Fatal(err)
	}
	if err := validateProjectionDesired(ctx, fixture.store, lease, 0, hashes); !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("stale validation = %v", err)
	}
	if err := refreshProjectionDesired(ctx, fixture.store, lease, 0, hashes); !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("stale refresh = %v", err)
	}
	if err := fixture.store.RecordProjectionConverged(ctx, lease, 0, hashes.Document, hashes.Selector, hashes.Publication); !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("stale convergence = %v", err)
	}
	if err := fixture.store.ReleaseProjectionLock(ctx, lease); err != nil {
		t.Fatal(err)
	}
}

func TestProjectionDesiredHashRefreshRequiresLiveToken(t *testing.T) {
	t.Parallel()
	fixture := newIAMStoreFixture(t)
	ctx := context.Background()
	orgID := fixture.orgs[0]
	lease, err := fixture.store.AcquireProjectionLock(ctx, orgID, "hash-test", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.database.Pool.Exec(ctx, `UPDATE iam_projection_status SET lock_expires_at=now()-interval '1 second' WHERE org_id=$1`, orgID); err != nil {
		t.Fatal(err)
	}
	replacement, err := fixture.store.AcquireProjectionLock(ctx, orgID, "replacement", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	hashes := ProjectionHashes{Document: strings.Repeat("a", 64), Selector: strings.Repeat("b", 64), Publication: strings.Repeat("c", 64)}
	if err := refreshProjectionDesired(ctx, fixture.store, lease, 0, hashes); !errors.Is(err, ErrProjectionLockLost) {
		t.Fatalf("stale token refresh = %v", err)
	}
	if err := validateProjectionDesired(ctx, fixture.store, replacement, 0, hashes); !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("replacement validation = %v", err)
	}
	if err := fixture.store.ReleaseProjectionLock(ctx, replacement); err != nil {
		t.Fatal(err)
	}
}

func TestProjectionDirectUserGlobalIsolationSemanticCheckAndBatchCheck(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	fixture := newIAMStoreFixture(t)
	seedProjectionDefaults(t, fixture)
	if _, err := fixture.database.Pool.Exec(ctx, `INSERT INTO catalog_items(id,source,name,snapshot_present) VALUES('global/payments','platform','payments',TRUE)`); err != nil {
		t.Fatal(err)
	}
	for _, orgID := range fixture.orgs {
		applyProjectionDirectUserPolicy(t, fixture, orgID, EffectAllow)
		applyProjectionPlatformPublication(t, fixture, orgID)
	}
	endpoint, err := testutil.SharedOpenFGA(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	if !strings.HasPrefix(endpoint, "http://") && !strings.HasPrefix(endpoint, "https://") {
		endpoint = "http://" + endpoint
	}
	storeName := fmt.Sprintf("iam-projection-%d", time.Now().UnixNano())
	fga, err := authz.NewOpenFGAStoreV2(ctx, endpoint, storeName)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := NewProjectionOpenFGAReader(ctx, endpoint, storeName)
	if err != nil {
		t.Fatal(err)
	}
	invalidating := authz.NewInvalidatingStore(fga, cache.NewMemory(10000), "memory")
	writer, err := NewScopedProjectionWriter(invalidating)
	if err != nil {
		t.Fatal(err)
	}
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	options := DefaultProjectionOptions()
	options.Owner = "real-openfga"
	projector, err := NewProjector(fixture.database, compiler, writer, reader, options)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := authz.NewOrganizationStoreResolver(fga)
	if err != nil {
		t.Fatal(err)
	}
	semantic, err := authz.NewDirectSemanticAuthorizer(resolver)
	if err != nil {
		t.Fatal(err)
	}
	refs := map[string]authz.ResourceRef{}
	for _, orgID := range fixture.orgs {
		ref, err := ProjectionResourceRef(orgID, "catalog_item", "global/payments", OwnershipPlatform)
		if err != nil {
			t.Fatal(err)
		}
		refs[orgID] = ref
		if _, err := projector.ReconcileOrganization(ctx, orgID); err != nil {
			t.Fatal(err)
		}
		assertProjectionSemanticDecision(t, ctx, semantic, orgID, ref, true)
	}
	beforeB := readProjectionOrgTuples(t, ctx, projector, fixture.orgs[1])

	applyProjectionDirectUserPolicy(t, fixture, fixture.orgs[0], EffectDeny)
	if _, err := projector.ReconcileOrganization(ctx, fixture.orgs[0]); err != nil {
		t.Fatal(err)
	}
	assertProjectionSemanticDecision(t, ctx, semantic, fixture.orgs[0], refs[fixture.orgs[0]], false)
	assertProjectionSemanticDecision(t, ctx, semantic, fixture.orgs[1], refs[fixture.orgs[1]], true)
	if after := readProjectionOrgTuples(t, ctx, projector, fixture.orgs[1]); !reflect.DeepEqual(beforeB, after) {
		t.Fatalf("org A deny changed org B tuples:\nbefore=%+v\nafter=%+v", beforeB, after)
	}

	applyProjectionDirectUserPolicy(t, fixture, fixture.orgs[0], EffectAllow)
	if _, err := projector.ReconcileOrganization(ctx, fixture.orgs[0]); err != nil {
		t.Fatal(err)
	}
	assertProjectionSemanticDecision(t, ctx, semantic, fixture.orgs[0], refs[fixture.orgs[0]], true)
	revision := projectionRevision(t, fixture, fixture.orgs[0])
	if _, err := fixture.store.DeleteRoleBinding(ctx, fixture.orgs[0], "projection-direct-binding", revision); err != nil {
		t.Fatal(err)
	}
	if _, err := projector.ReconcileOrganization(ctx, fixture.orgs[0]); err != nil {
		t.Fatal(err)
	}
	assertProjectionSemanticDecision(t, ctx, semantic, fixture.orgs[0], refs[fixture.orgs[0]], false)
	assertProjectionSemanticDecision(t, ctx, semantic, fixture.orgs[1], refs[fixture.orgs[1]], true)
	if after := readProjectionOrgTuples(t, ctx, projector, fixture.orgs[1]); !reflect.DeepEqual(beforeB, after) {
		t.Fatalf("org A revocation changed org B tuples:\nbefore=%+v\nafter=%+v", beforeB, after)
	}
	actual, err := fga.ReadAllTuples(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, tuple := range actual {
		if tuple.Object == "catalog_item:global/payments" {
			t.Fatalf("unscoped publishable tuple was projected: %+v", tuple)
		}
	}
	if fga.AuthorizationModelVersion() != authz.ModelV2Version {
		t.Fatalf("model changed: %s", fga.AuthorizationModelVersion())
	}
}

func projectionRevision(t *testing.T, fixture *iamStoreFixture, orgID string) int64 {
	t.Helper()
	var revision int64
	if err := fixture.database.Pool.QueryRow(context.Background(), `SELECT revision FROM iam_policy_sets WHERE org_id=$1`, orgID).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	return revision
}

func applyProjectionDirectUserPolicy(t *testing.T, fixture *iamStoreFixture, orgID string, effect Effect) {
	t.Helper()
	irn, err := NewIRN(orgID, "catalog_item", "global/payments")
	if err != nil {
		t.Fatal(err)
	}
	policy := Policy{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "projection-direct-policy"}, Statements: []Statement{{
		Sid: "Read", Effect: effect, Actions: []string{"catalog.items.read"}, Resources: []string{irn.String()},
	}}}
	bundle := Bundle{Policies: []Policy{policy}}
	if projectionRevision(t, fixture, orgID) == 1 {
		bundle.Roles = []Role{{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "projection-direct-role"}, PolicyRefs: []string{policy.Name}}}
		bundle.RoleBindings = []RoleBinding{{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "projection-direct-binding"}, RoleRef: "projection-direct-role", Subjects: []Subject{{Kind: SubjectUser, Name: "user-a"}}}}
	}
	resolver, err := NewSQLResourceResolver(fixture.database.Pool, DefaultResolverLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.store.ApplyBundle(context.Background(), bundle, ApplyOptions{ExpectedRevision: projectionRevision(t, fixture, orgID), Actor: "projection-test", Resolver: resolver}); err != nil {
		t.Fatal(err)
	}
}

func applyProjectionPlatformPublication(t *testing.T, fixture *iamStoreFixture, orgID string) {
	t.Helper()
	irn, err := NewIRN(orgID, "catalog_item", "global/payments")
	if err != nil {
		t.Fatal(err)
	}
	policy := ResourcePolicy{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "projection-platform-publication"}, Statements: []ResourcePolicyStatement{{
		Sid: "Publish", Effect: EffectAllow, Action: "catalog.items.publish", Resources: []string{irn.String()},
	}}}
	resolver, err := NewSQLResourceResolver(fixture.database.Pool, DefaultResolverLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.store.ApplyPlatformResourcePolicy(context.Background(), policy, ApplyOptions{ExpectedRevision: projectionRevision(t, fixture, orgID), Actor: "curator", Resolver: resolver}); err != nil {
		t.Fatal(err)
	}
}

func assertProjectionSemanticDecision(t *testing.T, ctx context.Context, semantic authz.SemanticAuthorizer, orgID string, ref authz.ResourceRef, want bool) {
	t.Helper()
	subject := authz.Subject{OrgID: authz.OrgID(orgID), UserID: "user-a"}
	allowed, err := semantic.Check(ctx, authz.CheckRequest{OrgID: authz.OrgID(orgID), Subject: subject, Action: "catalog.items.read", Resource: ref})
	if err != nil || allowed != want {
		t.Fatalf("Check %s = %t, %v; want %t", orgID, allowed, err, want)
	}
	decisions, err := semantic.BatchCheck(ctx, authz.BatchCheckRequest{OrgID: authz.OrgID(orgID), Subject: subject, Action: "catalog.items.read", ResourceKind: "catalog_item", Candidates: []authz.ResourceRef{ref}})
	if err != nil || len(decisions) != 1 || decisions[0].Allowed != want || decisions[0].Resource != ref {
		t.Fatalf("BatchCheck %s = %+v, %v; want %t", orgID, decisions, err, want)
	}
}

func readProjectionOrgTuples(t *testing.T, ctx context.Context, projector *Projector, orgID string) []authz.Tuple {
	t.Helper()
	projected, err := projector.load(ctx, orgID)
	if err != nil {
		t.Fatal(err)
	}
	actual, _, err := projector.readActual(ctx, orgID, projected.scope)
	if err != nil {
		t.Fatal(err)
	}
	return actual
}

func TestProjectionRedisInvalidationPreservesOtherOrganization(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	redisEndpoint, err := testutil.SharedRedis(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	redisURL := "redis://" + redisEndpoint + "/9"
	cacheA, err := cache.NewRedis(redisURL)
	if err != nil {
		t.Fatal(err)
	}
	defer cacheA.Close(context.Background())
	cacheB, err := cache.NewRedis(redisURL)
	if err != nil {
		t.Fatal(err)
	}
	defer cacheB.Close(context.Background())
	endpoint, err := testutil.SharedOpenFGA(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	if !strings.HasPrefix(endpoint, "http://") && !strings.HasPrefix(endpoint, "https://") {
		endpoint = "http://" + endpoint
	}
	storeName := fmt.Sprintf("iam-projection-redis-%d", time.Now().UnixNano())
	storeA, err := authz.NewOpenFGAStoreV2(ctx, endpoint, storeName)
	if err != nil {
		t.Fatal(err)
	}
	storeB, err := authz.OpenExistingOpenFGAStoreV2(ctx, endpoint, storeName)
	if err != nil {
		t.Fatal(err)
	}
	resolverA, _ := authz.NewOrganizationStoreResolver(storeA)
	resolverB, _ := authz.NewOrganizationStoreResolver(storeB)
	directA, err := authz.NewDirectSemanticAuthorizer(resolverA)
	if err != nil {
		t.Fatal(err)
	}
	directB, err := authz.NewDirectSemanticAuthorizer(resolverB)
	if err != nil {
		t.Fatal(err)
	}
	cachedA := authz.NewCachedSemanticAuthorizer(directA, cacheA, "redis", time.Minute)
	cachedB := authz.NewCachedSemanticAuthorizer(directB, cacheB, "redis", time.Minute)
	refA, _ := ProjectionResourceRef("org:org-a", "catalog_item", "global/payments", OwnershipPlatform)
	refB, _ := ProjectionResourceRef("org:org-b", "catalog_item", "global/payments", OwnershipPlatform)
	requestA := authz.CheckRequest{OrgID: "org:org-a", Subject: authz.Subject{OrgID: "org:org-a", UserID: "user-a"}, Action: "catalog.items.read", Resource: refA}
	requestB := authz.CheckRequest{OrgID: "org:org-b", Subject: authz.Subject{OrgID: "org:org-b", UserID: "user-a"}, Action: "catalog.items.read", Resource: refB}
	objectA, _ := refA.OpenFGAObject()
	objectB, _ := refB.OpenFGAObject()
	allowA := authz.Tuple{User: "user:user-a", Relation: "allow_catalog_items_read", Object: objectA}
	allowB := authz.Tuple{User: "user:user-a", Relation: "allow_catalog_items_read", Object: objectB}
	if err := storeA.WriteTuples(ctx, []authz.Tuple{allowA, allowB}); err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct {
		authorizer *authz.CachedSemanticAuthorizer
		request    authz.CheckRequest
	}{{cachedA, requestA}, {cachedB, requestA}, {cachedB, requestB}} {
		allowed, err := check.authorizer.Check(ctx, check.request)
		if err != nil || !allowed {
			t.Fatalf("prime Check = %t, %v", allowed, err)
		}
	}
	// Remove B directly so only an actually preserved B cache can return allow.
	if err := storeB.DeleteTuples(ctx, []authz.Tuple{allowB}); err != nil {
		t.Fatal(err)
	}
	writer, err := NewScopedProjectionWriter(authz.NewInvalidatingStore(storeA, cacheA, "redis"))
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.DeleteTuplesForOrganization(ctx, requestA.OrgID, []authz.Tuple{allowA}); err != nil {
		t.Fatal(err)
	}
	if allowed, err := cachedB.Check(ctx, requestA); err != nil || allowed {
		t.Fatalf("cross-client A projection revocation = %t, %v", allowed, err)
	}
	if allowed, err := cachedB.Check(ctx, requestB); err != nil || !allowed {
		t.Fatalf("A projection invalidation flushed B = %t, %v", allowed, err)
	}
}
