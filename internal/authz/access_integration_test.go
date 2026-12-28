//go:build integration

package authz

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/cache"
	"github.com/7K-Inari/inari-server/internal/testutil"
)

func directSemanticForIntegration(t testing.TB, store *OpenFGAStore) *DirectSemanticAuthorizer {
	t.Helper()
	resolver, err := NewOrganizationStoreResolver(store)
	if err != nil {
		t.Fatal(err)
	}
	direct, err := NewDirectSemanticAuthorizer(resolver)
	if err != nil {
		t.Fatal(err)
	}
	return direct
}

func TestSemanticAuthorizerAgainstOpenFGA(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	store := newModelV2IntegrationStore(t, ctx)
	direct := directSemanticForIntegration(t, store)
	backend := cache.NewMemory(1000)
	cached := NewCachedSemanticAuthorizer(direct, backend, "memory", time.Minute)
	resolver, err := NewOrganizationStoreResolver(store)
	if err != nil {
		t.Fatal(err)
	}
	authorizer, err := NewSemanticAuthorizer(resolver, backend, "memory", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	invalidating := NewInvalidatingStore(store, backend, "memory")
	request := canonicalCheckRequest()
	relation := modelV2Relation(t, string(request.Action), request.Resource.Kind)
	allow := Tuple{User: "user:user-1", Relation: "allow_" + relation, Object: modelV2Object(t, request.Resource)}
	writeModelV2Tuples(t, ctx, store, []Tuple{allow})

	for range 2 {
		allowed, err := authorizer.Check(ctx, request)
		if err != nil || !allowed {
			t.Fatalf("direct semantic allow = %t, %v", allowed, err)
		}
	}
	otherSubject := request
	otherSubject.Subject.UserID = "bob"
	if allowed, err := direct.Check(ctx, otherSubject); err != nil || allowed {
		t.Fatalf("default deny = %t, %v", allowed, err)
	}

	deny := Tuple{User: "user:user-1", Relation: "deny_" + relation, Object: modelV2Object(t, request.Resource)}
	if err := invalidating.WriteTuplesForOrganization(ctx, request.OrgID, []Tuple{deny}); err != nil {
		t.Fatalf("scoped deny write: %v", err)
	}
	if allowed, err := authorizer.Check(ctx, request); err != nil || allowed {
		t.Fatalf("explicit deny after scoped invalidation = %t, %v", allowed, err)
	}

	inherited := request
	inherited.Subject.UserID = "inherited"
	organization := organizationResource(request.OrgID)
	publication, err := (PublicationEdge{Resource: request.Resource, Parent: organization}).Tuple()
	if err != nil {
		t.Fatal(err)
	}
	writeModelV2Tuples(t, ctx, store, []Tuple{
		{User: "user:inherited", Relation: "allow_" + relation, Object: modelV2Object(t, organization)},
		publication,
	})
	if allowed, err := authorizer.Check(ctx, inherited); err != nil || !allowed {
		t.Fatalf("inherited semantic allow = %t, %v", allowed, err)
	}

	action, found := CanonicalActionRegistry().LookupAction("organization.admin")
	if !found || !action.Sensitive {
		t.Fatal("organization.admin must be registry-sensitive")
	}
	sensitive := requestForAction(action)
	sensitiveRelation := modelV2Relation(t, action.ID, sensitive.Resource.Kind)
	sensitiveAllow := Tuple{User: "user:user-1", Relation: "allow_" + sensitiveRelation, Object: modelV2Object(t, sensitive.Resource)}
	writeModelV2Tuples(t, ctx, store, []Tuple{sensitiveAllow})
	if allowed, err := authorizer.Check(ctx, sensitive); err != nil || !allowed {
		t.Fatalf("sensitive allow = %t, %v", allowed, err)
	}
	// Populate an intentionally stale sensitive allow through the cache decorator,
	// then revoke directly without invalidation. The registry-fresh path must deny.
	if allowed, err := cached.Check(ctx, sensitive); err != nil || !allowed {
		t.Fatalf("prime stale sensitive allow = %t, %v", allowed, err)
	}
	if err := store.DeleteTuples(ctx, []Tuple{sensitiveAllow}); err != nil {
		t.Fatal(err)
	}
	if allowed, err := authorizer.Check(ctx, sensitive); err != nil || allowed {
		t.Fatalf("fresh sensitive revocation = %t, %v; want direct deny", allowed, err)
	}
}

func TestSemanticRedisInvalidationAcrossIndependentClients(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	redisEndpoint, err := testutil.SharedRedis(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	redisURL := "redis://" + redisEndpoint + "/8"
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

	storeA := newModelV2IntegrationStore(t, ctx)
	storeB, err := OpenExistingOpenFGAStoreV2(ctx, modelV2IntegrationEndpoint(t), storeA.storeName)
	if err != nil {
		t.Fatal(err)
	}
	directA := directSemanticForIntegration(t, storeA)
	directB := directSemanticForIntegration(t, storeB)
	cachedA := NewCachedSemanticAuthorizer(directA, cacheA, "redis", time.Minute)
	cachedB := NewCachedSemanticAuthorizer(directB, cacheB, "redis", time.Minute)
	invalidatingA := NewInvalidatingStore(storeA, cacheA, "redis")

	orgA := canonicalCheckRequest()
	orgB := canonicalCheckRequest()
	orgB.OrgID = "org:other"
	orgB.Subject.OrgID = "org:other"
	orgB.Resource.OrgID = "org:other"
	orgB.Resource.ID = "item-other"
	relation := modelV2Relation(t, string(orgA.Action), orgA.Resource.Kind)
	allowA := Tuple{User: "user:user-1", Relation: "allow_" + relation, Object: modelV2Object(t, orgA.Resource)}
	allowB := Tuple{User: "user:user-1", Relation: "allow_" + relation, Object: modelV2Object(t, orgB.Resource)}
	writeModelV2Tuples(t, ctx, storeA, []Tuple{allowA, allowB})

	// Prime A and B through independent client B and ordinary client A.
	for _, check := range []struct {
		authorizer *CachedSemanticAuthorizer
		request    CheckRequest
	}{{cachedA, orgA}, {cachedB, orgA}, {cachedB, orgB}} {
		allowed, err := check.authorizer.Check(ctx, check.request)
		if err != nil || !allowed {
			t.Fatalf("prime Check = %t, %v", allowed, err)
		}
	}
	// Revoke B directly without invalidation so only a genuinely preserved B cache
	// can continue returning allow after A's scoped invalidation.
	if err := storeB.DeleteTuples(ctx, []Tuple{allowB}); err != nil {
		t.Fatal(err)
	}
	if allowed, err := directB.Check(ctx, orgB); err != nil || allowed {
		t.Fatalf("direct B revocation setup = %t, %v", allowed, err)
	}
	if err := invalidatingA.DeleteTuplesForOrganization(ctx, orgA.OrgID, []Tuple{allowA}); err != nil {
		t.Fatal(err)
	}
	if allowed, err := cachedB.Check(ctx, orgA); err != nil || allowed {
		t.Fatalf("cross-client A revocation = %t, %v; want fresh deny", allowed, err)
	}
	if allowed, err := cachedB.Check(ctx, orgB); err != nil || !allowed {
		t.Fatalf("A invalidation flushed B entry = %t, %v; want retained cached allow", allowed, err)
	}
}

func TestSemanticCacheFailureUsesDirectOpenFGA(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	store := newModelV2IntegrationStore(t, ctx)
	direct := directSemanticForIntegration(t, store)
	authorizer := NewCachedSemanticAuthorizer(direct, errCache{}, "redis", time.Minute)
	request := canonicalCheckRequest()
	relation := modelV2Relation(t, string(request.Action), request.Resource.Kind)
	writeModelV2Tuples(t, ctx, store, []Tuple{{User: "user:user-1", Relation: "allow_" + relation, Object: modelV2Object(t, request.Resource)}})
	if allowed, err := authorizer.Check(ctx, request); err != nil || !allowed {
		t.Fatalf("cache-failure direct allow = %t, %v", allowed, err)
	}
	request.Resource.ID = "missing"
	if allowed, err := authorizer.Check(ctx, request); err != nil || allowed {
		t.Fatalf("cache-failure direct deny = %t, %v", allowed, err)
	}
}

func TestSemanticRedisGenerationLossDoesNotRestoreStaleDecision(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	redisEndpoint, err := testutil.SharedRedis(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	backend, err := cache.NewRedis("redis://" + redisEndpoint + "/8")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close(context.Background())
	store := newModelV2IntegrationStore(t, ctx)
	direct := directSemanticForIntegration(t, store)
	authorizer := NewCachedSemanticAuthorizer(direct, backend, "redis", time.Minute)
	invalidating := NewInvalidatingStore(store, backend, "redis")

	request := canonicalCheckRequest()
	request.OrgID = OrgID(fmt.Sprintf("org:generation-loss-%d", time.Now().UnixNano()))
	request.Subject.OrgID = request.OrgID
	request.Resource.OrgID = request.OrgID
	relation := modelV2Relation(t, string(request.Action), request.Resource.Kind)
	allow := Tuple{User: "user:user-1", Relation: "allow_" + relation, Object: modelV2Object(t, request.Resource)}
	writeModelV2Tuples(t, ctx, store, []Tuple{allow})
	if allowed, err := authorizer.Check(ctx, request); err != nil || !allowed {
		t.Fatalf("prime Check = %t, %v; want allow", allowed, err)
	}
	if err := invalidating.DeleteTuplesForOrganization(ctx, request.OrgID, []Tuple{allow}); err != nil {
		t.Fatal(err)
	}
	if allowed, err := direct.Check(ctx, request); err != nil || allowed {
		t.Fatalf("direct revocation setup = %t, %v; want deny", allowed, err)
	}
	revokedGeneration, hit, err := backend.Get(ctx, organizationGenerationKey(request.OrgID))
	if err != nil || !hit {
		t.Fatalf("revoked generation = %q, hit=%t, err=%v", revokedGeneration, hit, err)
	}
	if err := backend.Delete(ctx, organizationGenerationKey(request.OrgID)); err != nil {
		t.Fatal(err)
	}
	if allowed, err := authorizer.Check(ctx, request); err != nil || allowed {
		t.Fatalf("Check after real Redis generation loss = %t, %v; want fresh deny", allowed, err)
	}
	recoveredGeneration, hit, err := backend.Get(ctx, organizationGenerationKey(request.OrgID))
	if err != nil || !hit {
		t.Fatalf("recovered generation = %q, hit=%t, err=%v", recoveredGeneration, hit, err)
	}
	requireOpaqueGenerationToken(t, recoveredGeneration)
	if recoveredGeneration == revokedGeneration {
		t.Fatal("real Redis generation loss restored the revoked token")
	}
}
