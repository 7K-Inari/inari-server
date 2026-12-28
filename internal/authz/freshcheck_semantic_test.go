package authz

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/cache"
)

func requestForAction(action ActionSpec) CheckRequest {
	kind := action.Resources[0]
	resourceID := "resource-1"
	if kind == "organization" {
		resourceID = "acme"
	}
	return CheckRequest{
		OrgID:    "org:acme",
		Subject:  Subject{OrgID: "org:acme", UserID: "user-1"},
		Action:   Action(action.ID),
		Resource: ResourceRef{OrgID: "org:acme", Kind: kind, ID: resourceID},
	}
}

func TestNewSemanticAuthorizerRequiresResolver(t *testing.T) {
	if _, err := NewSemanticAuthorizer(nil, cache.NewMemory(10), "memory", time.Minute); err == nil {
		t.Fatal("nil resolver unexpectedly constructed semantic authorizer")
	}
}

func TestRegistryFreshCheckAuthorizerRoutesEveryCanonicalAction(t *testing.T) {
	registry := CanonicalActionRegistry()
	for _, action := range registry.Actions() {
		if action.Class != ActionClassIdentity {
			continue
		}
		t.Run(action.ID, func(t *testing.T) {
			cachedInner := newCountingSemanticAuthorizer()
			freshInner := newCountingSemanticAuthorizer()
			backend := &operationCountingCache{Cache: cache.NewMemory(100)}
			cached := NewCachedSemanticAuthorizer(cachedInner, backend, "memory", time.Minute)
			authorizer := NewRegistryFreshCheckAuthorizer(cached, freshInner)
			request := requestForAction(action)
			for range 2 {
				if _, err := authorizer.Check(context.Background(), request); err != nil {
					t.Fatalf("Check: %v", err)
				}
			}
			cachedCalls, _ := cachedInner.counts()
			freshCalls, _ := freshInner.counts()
			if action.Sensitive {
				if freshCalls != 2 || cachedCalls != 0 {
					t.Fatalf("sensitive fresh/cached calls = %d/%d, want 2/0", freshCalls, cachedCalls)
				}
				if backend.gets.Load() != 0 || backend.sets.Load() != 0 || backend.increments.Load() != 0 {
					t.Fatalf("sensitive action touched cache: gets=%d sets=%d increments=%d", backend.gets.Load(), backend.sets.Load(), backend.increments.Load())
				}
				return
			}
			if freshCalls != 0 || cachedCalls != 1 {
				t.Fatalf("ordinary fresh/cached calls = %d/%d, want 0/1", freshCalls, cachedCalls)
			}
			if backend.gets.Load() == 0 || backend.sets.Load() == 0 {
				t.Fatal("ordinary action did not use cache")
			}
		})
	}
}

func TestRegistryFreshCheckAuthorizerIgnoresStaleSensitiveAllow(t *testing.T) {
	cachedInner := newCountingSemanticAuthorizer()
	freshInner := newCountingSemanticAuthorizer()
	backend := cache.NewMemory(100)
	cached := NewCachedSemanticAuthorizer(cachedInner, backend, "memory", time.Minute)
	authorizer := NewRegistryFreshCheckAuthorizer(cached, freshInner)
	action, found := CanonicalActionRegistry().LookupAction("clusters.kubectl")
	if !found || !action.Sensitive {
		t.Fatal("clusters.kubectl must be registry-sensitive")
	}
	request := requestForAction(action)
	cachedInner.setAllowed(request, true)
	if allowed, err := cached.Check(context.Background(), request); err != nil || !allowed {
		t.Fatalf("prime stale allow = %t, %v", allowed, err)
	}
	cachedInner.setAllowed(request, false)
	if allowed, err := authorizer.Check(context.Background(), request); err != nil || allowed {
		t.Fatalf("fresh sensitive revocation = %t, %v; want direct deny", allowed, err)
	}
	freshCalls, _ := freshInner.counts()
	if freshCalls != 1 {
		t.Fatalf("fresh calls = %d, want 1", freshCalls)
	}
}

func TestRegistryFreshCheckAuthorizerRejectsInvalidActionWithoutCalls(t *testing.T) {
	cachedInner := newCountingSemanticAuthorizer()
	freshInner := newCountingSemanticAuthorizer()
	backend := &operationCountingCache{Cache: cache.NewMemory(100)}
	cached := NewCachedSemanticAuthorizer(cachedInner, backend, "memory", time.Minute)
	authorizer := NewRegistryFreshCheckAuthorizer(cached, freshInner)
	request := canonicalCheckRequest()
	request.Action = "catalog.items.publish"
	if allowed, err := authorizer.Check(context.Background(), request); err == nil || allowed {
		t.Fatalf("publication Check = %t, %v; want validation error", allowed, err)
	}
	cachedCalls, _ := cachedInner.counts()
	freshCalls, _ := freshInner.counts()
	if cachedCalls != 0 || freshCalls != 0 || backend.gets.Load() != 0 {
		t.Fatalf("invalid action reached dependencies: cached=%d fresh=%d cache-gets=%d", cachedCalls, freshCalls, backend.gets.Load())
	}
}

func TestRegistryFreshCheckAuthorizerBatchCheckNeverUsesCache(t *testing.T) {
	cachedInner := newCountingSemanticAuthorizer()
	freshInner := newCountingSemanticAuthorizer()
	backend := &operationCountingCache{Cache: cache.NewMemory(100)}
	cached := NewCachedSemanticAuthorizer(cachedInner, backend, "memory", time.Minute)
	authorizer := NewRegistryFreshCheckAuthorizer(cached, freshInner)
	request := canonicalBatchCheckRequest(2)
	request.Action = "resource_instances.delete"
	request.ResourceKind = "resource_instance"
	for index := range request.Candidates {
		request.Candidates[index].Kind = "resource_instance"
	}
	decisions, err := authorizer.BatchCheck(context.Background(), request)
	if err != nil || len(decisions) != 2 {
		t.Fatalf("BatchCheck = %+v, %v", decisions, err)
	}
	_, cachedBatchCalls := cachedInner.counts()
	_, freshBatchCalls := freshInner.counts()
	if cachedBatchCalls != 0 || freshBatchCalls != 1 {
		t.Fatalf("cached/fresh BatchCheck calls = %d/%d, want 0/1", cachedBatchCalls, freshBatchCalls)
	}
	if backend.gets.Load() != 0 || backend.sets.Load() != 0 || backend.increments.Load() != 0 {
		t.Fatal("BatchCheck touched cache")
	}
}

type errorSemanticAuthorizer struct{ err error }

func (a errorSemanticAuthorizer) Check(context.Context, CheckRequest) (bool, error) {
	return false, a.err
}
func (a errorSemanticAuthorizer) BatchCheck(context.Context, BatchCheckRequest) ([]BatchCheckDecision, error) {
	return nil, a.err
}
func (a errorSemanticAuthorizer) AuthorizationModelVersion() string { return ModelV2Version }

func TestRegistryFreshCheckAuthorizerPropagatesOpenFGAError(t *testing.T) {
	want := errors.New("OpenFGA unavailable")
	action, _ := CanonicalActionRegistry().LookupAction("organization.admin")
	authorizer := NewRegistryFreshCheckAuthorizer(newCountingSemanticAuthorizer(), errorSemanticAuthorizer{err: want})
	allowed, err := authorizer.Check(context.Background(), requestForAction(action))
	if allowed || !errors.Is(err, want) {
		t.Fatalf("Check = %t, %v; want false and OpenFGA error", allowed, err)
	}
}
