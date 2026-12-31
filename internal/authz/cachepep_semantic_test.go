package authz

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/cache"
)

type countingSemanticAuthorizer struct {
	mu         sync.Mutex
	allowed    map[string]bool
	checks     int
	batchCalls int
}

func newCountingSemanticAuthorizer() *countingSemanticAuthorizer {
	return &countingSemanticAuthorizer{allowed: map[string]bool{}}
}

func semanticRequestKey(request CheckRequest) string {
	return fmt.Sprintf("%s|%s|%s|%s|%s|%s", request.OrgID, request.Subject.UserID, request.Action, request.Resource.Kind, request.Resource.ID, request.Subject.OrgID)
}

func (a *countingSemanticAuthorizer) Check(_ context.Context, request CheckRequest) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.checks++
	return a.allowed[semanticRequestKey(request)], nil
}

func (a *countingSemanticAuthorizer) BatchCheck(_ context.Context, request BatchCheckRequest) ([]BatchCheckDecision, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.batchCalls++
	decisions := make([]BatchCheckDecision, len(request.Candidates))
	for index, candidate := range request.Candidates {
		decisions[index] = BatchCheckDecision{Resource: candidate, Allowed: true}
	}
	return decisions, nil
}

func (a *countingSemanticAuthorizer) AuthorizationModelVersion() string { return ModelV2Version }

func (a *countingSemanticAuthorizer) setAllowed(request CheckRequest, allowed bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.allowed[semanticRequestKey(request)] = allowed
}

func (a *countingSemanticAuthorizer) counts() (int, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.checks, a.batchCalls
}

type operationCountingCache struct {
	cache.Cache
	gets       atomic.Int64
	sets       atomic.Int64
	increments atomic.Int64
}

func (c *operationCountingCache) Get(ctx context.Context, key string) (string, bool, error) {
	c.gets.Add(1)
	return c.Cache.Get(ctx, key)
}
func (c *operationCountingCache) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	c.sets.Add(1)
	return c.Cache.Set(ctx, key, value, ttl)
}
func (c *operationCountingCache) Increment(ctx context.Context, key string) (int64, error) {
	c.increments.Add(1)
	return c.Cache.Increment(ctx, key)
}

func TestCachedSemanticAuthorizerCachesAllowsAndDenies(t *testing.T) {
	inner := newCountingSemanticAuthorizer()
	allowedRequest := canonicalCheckRequest()
	inner.setAllowed(allowedRequest, true)
	deniedRequest := canonicalCheckRequest()
	deniedRequest.Resource.ID = "denied-item"
	authorizer := NewCachedSemanticAuthorizer(inner, cache.NewMemory(100), "memory", time.Minute)
	for index := 0; index < 3; index++ {
		allowed, err := authorizer.Check(context.Background(), allowedRequest)
		if err != nil || !allowed {
			t.Fatalf("allowed Check %d = %t, %v", index, allowed, err)
		}
		denied, err := authorizer.Check(context.Background(), deniedRequest)
		if err != nil || denied {
			t.Fatalf("denied Check %d = %t, %v", index, denied, err)
		}
	}
	if checks, _ := inner.counts(); checks != 2 {
		t.Fatalf("inner checks = %d, want one upstream call per allow/deny key", checks)
	}
}

func TestCachedSemanticAuthorizerSeparatesOrganizations(t *testing.T) {
	inner := newCountingSemanticAuthorizer()
	orgA := canonicalCheckRequest()
	inner.setAllowed(orgA, true)
	orgB := canonicalCheckRequest()
	orgB.OrgID = "org:other"
	orgB.Subject.OrgID = "org:other"
	orgB.Resource.OrgID = "org:other"
	authorizer := NewCachedSemanticAuthorizer(inner, cache.NewMemory(100), "memory", time.Minute)
	for range 2 {
		if allowed, err := authorizer.Check(context.Background(), orgA); err != nil || !allowed {
			t.Fatalf("org A Check = %t, %v", allowed, err)
		}
		if allowed, err := authorizer.Check(context.Background(), orgB); err != nil || allowed {
			t.Fatalf("org B Check = %t, %v", allowed, err)
		}
	}
	if checks, _ := inner.counts(); checks != 2 {
		t.Fatalf("inner checks = %d, want separate A/B cache entries", checks)
	}
}

func TestInvalidatingStoreOrganizationDoesNotFlushOtherOrganizationOrPlatform(t *testing.T) {
	ctx := context.Background()
	backend := cache.NewMemory(100)
	inner := newCountingSemanticAuthorizer()
	orgA := canonicalCheckRequest()
	orgB := canonicalCheckRequest()
	orgB.OrgID = "org:other"
	orgB.Subject.OrgID = "org:other"
	orgB.Resource.OrgID = "org:other"
	inner.setAllowed(orgA, true)
	inner.setAllowed(orgB, true)
	authorizer := NewCachedSemanticAuthorizer(inner, backend, "memory", time.Minute)
	for _, request := range []CheckRequest{orgA, orgB} {
		if allowed, err := authorizer.Check(ctx, request); err != nil || !allowed {
			t.Fatalf("prime Check = %t, %v", allowed, err)
		}
	}
	beforeB, _, err := backend.Get(ctx, organizationGenerationKey(orgB.OrgID))
	if err != nil {
		t.Fatal(err)
	}
	beforePlatform, _, err := backend.Get(ctx, platformBreakGlassGenerationKey)
	if err != nil {
		t.Fatal(err)
	}

	store := &releaseCountingStore{countingStore: newCountingStore(), release: ModelV2Version}
	invalidating := NewInvalidatingStore(store, backend, "memory")
	inner.setAllowed(orgA, false)
	if err := invalidating.WriteTuplesForOrganization(ctx, orgA.OrgID, []Tuple{{User: "user:user-1", Relation: "allow_catalog_items_read", Object: "catalog_item:item-1"}}); err != nil {
		t.Fatal(err)
	}
	if allowed, err := authorizer.Check(ctx, orgA); err != nil || allowed {
		t.Fatalf("org A after invalidation = %t, %v; want fresh deny", allowed, err)
	}
	checksBeforeB, _ := inner.counts()
	if allowed, err := authorizer.Check(ctx, orgB); err != nil || !allowed {
		t.Fatalf("org B cached Check = %t, %v", allowed, err)
	}
	if checksAfterB, _ := inner.counts(); checksAfterB != checksBeforeB {
		t.Fatalf("org A write flushed org B cache: checks %d -> %d", checksBeforeB, checksAfterB)
	}
	afterB, _, _ := backend.Get(ctx, organizationGenerationKey(orgB.OrgID))
	afterPlatform, _, _ := backend.Get(ctx, platformBreakGlassGenerationKey)
	if afterB != beforeB || afterPlatform != beforePlatform {
		t.Fatalf("unrelated generations changed: B %q -> %q, platform %q -> %q", beforeB, afterB, beforePlatform, afterPlatform)
	}

	inner.setAllowed(orgA, true)
	if err := invalidating.DeleteTuplesForOrganization(ctx, orgA.OrgID, []Tuple{{User: "user:user-1", Relation: "allow_catalog_items_read", Object: "catalog_item:item-1"}}); err != nil {
		t.Fatal(err)
	}
	if allowed, err := authorizer.Check(ctx, orgA); err != nil || !allowed {
		t.Fatalf("org A after delete invalidation = %t, %v; want fresh allow", allowed, err)
	}

	if err := invalidating.WritePlatformBreakGlassTuples(ctx, []Tuple{{User: "user:root", Relation: RelationSuperuser, Object: ObjectPlatform}}); err != nil {
		t.Fatal(err)
	}
	platformGeneration, _, _ := backend.Get(ctx, platformBreakGlassGenerationKey)
	requireOpaqueGenerationToken(t, platformGeneration)
	if err := invalidating.DeletePlatformBreakGlassTuples(ctx, []Tuple{{User: "user:root", Relation: RelationSuperuser, Object: ObjectPlatform}}); err != nil {
		t.Fatal(err)
	}
	rotatedPlatformGeneration, _, _ := backend.Get(ctx, platformBreakGlassGenerationKey)
	requireOpaqueGenerationToken(t, rotatedPlatformGeneration)
	if rotatedPlatformGeneration == platformGeneration {
		t.Fatal("platform delete reused its prior generation token")
	}
	finalB, _, _ := backend.Get(ctx, organizationGenerationKey(orgB.OrgID))
	if finalB != beforeB {
		t.Fatalf("platform invalidation changed org B generation %q -> %q", beforeB, finalB)
	}
}

type releaseCountingStore struct {
	*countingStore
	release string
}

func (s *releaseCountingStore) AuthorizationModelVersion() string { return s.release }

func TestScopedV2WritersRejectInvalidReleaseBeforeWrites(t *testing.T) {
	stores := map[string]Store{
		"missing metadata": newCountingStore(),
		"empty release":    &releaseCountingStore{countingStore: newCountingStore(), release: ""},
		"v1 release":       &releaseCountingStore{countingStore: newCountingStore(), release: "v1-sha256-legacy"},
		"unknown release":  &releaseCountingStore{countingStore: newCountingStore(), release: "unknown"},
		"mismatched v2":    &releaseCountingStore{countingStore: newCountingStore(), release: "v2-sha256-unknown"},
	}
	for name, store := range stores {
		t.Run(name, func(t *testing.T) {
			operations := []struct {
				name string
				call func(*InvalidatingStore) error
			}{
				{name: "organization write", call: func(store *InvalidatingStore) error {
					return store.WriteTuplesForOrganization(context.Background(), "org:acme", []Tuple{{}})
				}},
				{name: "organization delete", call: func(store *InvalidatingStore) error {
					return store.DeleteTuplesForOrganization(context.Background(), "org:acme", []Tuple{{}})
				}},
				{name: "platform write", call: func(store *InvalidatingStore) error {
					return store.WritePlatformBreakGlassTuples(context.Background(), []Tuple{{}})
				}},
				{name: "platform delete", call: func(store *InvalidatingStore) error {
					return store.DeletePlatformBreakGlassTuples(context.Background(), []Tuple{{}})
				}},
			}
			for _, operation := range operations {
				t.Run(operation.name, func(t *testing.T) {
					invalidating := NewInvalidatingStore(store, cache.NewMemory(10), "memory")
					if err := operation.call(invalidating); err == nil || !strings.Contains(err.Error(), "ModelV2") && !strings.Contains(err.Error(), "release metadata") {
						t.Fatalf("scoped operation error = %v, want release rejection", err)
					}
					var writes, deletes int
					switch typed := store.(type) {
					case *countingStore:
						writes, deletes = typed.writes, typed.deletes
					case *releaseCountingStore:
						writes, deletes = typed.writes, typed.deletes
					}
					if writes != 0 || deletes != 0 {
						t.Fatalf("invalid release reached inner store: writes=%d deletes=%d", writes, deletes)
					}
				})
			}
		})
	}
}

func TestCachedSemanticAuthorizerCacheOutageUsesDirectDecision(t *testing.T) {
	inner := newCountingSemanticAuthorizer()
	request := canonicalCheckRequest()
	inner.setAllowed(request, true)
	authorizer := NewCachedSemanticAuthorizer(inner, errCache{}, "redis", time.Minute)
	for index := 0; index < 3; index++ {
		allowed, err := authorizer.Check(context.Background(), request)
		if err != nil || !allowed {
			t.Fatalf("Check %d with cache down = %t, %v", index, allowed, err)
		}
	}
	if checks, _ := inner.counts(); checks != 3 {
		t.Fatalf("inner checks = %d, want direct decision on every call", checks)
	}
}

func TestCachedSemanticAuthorizerBatchCheckNeverUsesCache(t *testing.T) {
	inner := newCountingSemanticAuthorizer()
	backend := &operationCountingCache{Cache: cache.NewMemory(100)}
	authorizer := NewCachedSemanticAuthorizer(inner, backend, "memory", time.Minute)
	request := canonicalBatchCheckRequest(2)
	for range 2 {
		decisions, err := authorizer.BatchCheck(context.Background(), request)
		if err != nil || len(decisions) != 2 {
			t.Fatalf("BatchCheck = %+v, %v", decisions, err)
		}
	}
	_, batchCalls := inner.counts()
	if batchCalls != 2 {
		t.Fatalf("inner BatchCheck calls = %d, want 2", batchCalls)
	}
	if backend.gets.Load() != 0 || backend.sets.Load() != 0 || backend.increments.Load() != 0 {
		t.Fatalf("BatchCheck touched cache: gets=%d sets=%d increments=%d", backend.gets.Load(), backend.sets.Load(), backend.increments.Load())
	}
}

func TestInvalidatingStoreConcurrentOrganizationInvalidation(t *testing.T) {
	backend := &operationCountingCache{Cache: cache.NewMemory(100)}
	store := &releaseCountingStore{countingStore: newCountingStore(), release: ModelV2Version}
	invalidating := NewInvalidatingStore(store, backend, "memory")
	const workers = 8
	const writesPerWorker = 20
	var wait sync.WaitGroup
	for worker := range workers {
		wait.Add(1)
		go func() {
			defer wait.Done()
			orgID := OrgID("org:a")
			if worker%2 == 1 {
				orgID = "org:b"
			}
			for range writesPerWorker {
				if err := invalidating.WriteTuplesForOrganization(context.Background(), orgID, []Tuple{{}}); err != nil {
					t.Errorf("WriteTuplesForOrganization: %v", err)
				}
			}
		}()
	}
	wait.Wait()
	generations := make(map[OrgID]string, 2)
	for _, orgID := range []OrgID{"org:a", "org:b"} {
		generation, hit, err := backend.Get(context.Background(), organizationGenerationKey(orgID))
		if err != nil || !hit {
			t.Errorf("%s generation = %q, hit=%t, err=%v", orgID, generation, hit, err)
			continue
		}
		requireOpaqueGenerationToken(t, generation)
		generations[orgID] = generation
	}
	if generations["org:a"] == generations["org:b"] {
		t.Fatal("concurrent organization writers shared a generation token")
	}
	if increments := backend.increments.Load(); increments != 0 {
		t.Fatalf("V2 scoped writers used numeric Increment %d times", increments)
	}
}

type blockingSemanticAuthorizer struct {
	calls   atomic.Int64
	allowed atomic.Bool
	started chan struct{}
	release chan struct{}
}

func (a *blockingSemanticAuthorizer) Check(context.Context, CheckRequest) (bool, error) {
	call := a.calls.Add(1)
	allowed := a.allowed.Load()
	if call == 1 {
		close(a.started)
		<-a.release
	}
	return allowed, nil
}
func (a *blockingSemanticAuthorizer) BatchCheck(context.Context, BatchCheckRequest) ([]BatchCheckDecision, error) {
	return nil, nil
}
func (a *blockingSemanticAuthorizer) AuthorizationModelVersion() string { return ModelV2Version }

func TestCachedSemanticAuthorizerCannotServeStaleSetFromPriorGeneration(t *testing.T) {
	backend := cache.NewMemory(100)
	inner := &blockingSemanticAuthorizer{started: make(chan struct{}), release: make(chan struct{})}
	authorizer := NewCachedSemanticAuthorizer(inner, backend, "memory", time.Minute)
	request := canonicalCheckRequest()
	firstDone := make(chan bool, 1)
	go func() {
		allowed, _ := authorizer.Check(context.Background(), request)
		firstDone <- allowed
	}()
	select {
	case <-inner.started:
	case <-time.After(time.Second):
		t.Fatal("cached semantic Check did not call its inner authorizer")
	}
	store := &releaseCountingStore{countingStore: newCountingStore(), release: ModelV2Version}
	invalidating := NewInvalidatingStore(store, backend, "memory")
	if err := invalidating.WriteTuplesForOrganization(context.Background(), request.OrgID, []Tuple{{}}); err != nil {
		t.Fatal(err)
	}
	inner.allowed.Store(true)
	close(inner.release)
	if allowed := <-firstDone; allowed {
		t.Fatal("first in-flight decision = true, want captured pre-write deny")
	}
	allowed, err := authorizer.Check(context.Background(), request)
	if err != nil || !allowed {
		t.Fatalf("post-write Check = %t, %v; want fresh allow", allowed, err)
	}
	if calls := inner.calls.Load(); calls != 2 {
		t.Fatalf("inner calls = %d, want stale generation entry bypassed", calls)
	}
}

func TestCachedSemanticAuthorizerGenerationEvictionDoesNotRestoreStaleDecision(t *testing.T) {
	ctx := context.Background()
	backend := cache.NewMemory(10)
	inner := newCountingSemanticAuthorizer()
	request := canonicalCheckRequest()
	inner.setAllowed(request, true)
	authorizer := NewCachedSemanticAuthorizer(inner, backend, "memory", time.Minute)
	if allowed, err := authorizer.Check(ctx, request); err != nil || !allowed {
		t.Fatalf("prime Check = %t, %v; want allow", allowed, err)
	}

	store := &releaseCountingStore{countingStore: newCountingStore(), release: ModelV2Version}
	invalidating := NewInvalidatingStore(store, backend, "memory")
	if err := invalidating.WriteTuplesForOrganization(ctx, request.OrgID, []Tuple{{}}); err != nil {
		t.Fatal(err)
	}
	inner.setAllowed(request, false)

	// Simulate cache eviction of the generation key independently of its decisions.
	if err := backend.Delete(ctx, organizationGenerationKey(request.OrgID)); err != nil {
		t.Fatal(err)
	}
	allowed, err := authorizer.Check(ctx, request)
	checks, _ := inner.counts()
	if err != nil || allowed || checks != 2 {
		t.Fatalf("Check after generation eviction = %t, %v with %d upstream calls; want fresh deny with 2 calls", allowed, err, checks)
	}
}
