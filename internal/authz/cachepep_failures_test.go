package authz

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/cache"
)

type selectiveFailureCache struct {
	cache.Cache
	failDecisionGet bool
	failSet         bool
	failIncrement   bool
}

func (c selectiveFailureCache) Get(ctx context.Context, key string) (string, bool, error) {
	if c.failDecisionGet && strings.Contains(key, ":decision:") {
		return "", false, errCacheDown
	}
	return c.Cache.Get(ctx, key)
}
func (c selectiveFailureCache) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	if c.failSet {
		return errCacheDown
	}
	return c.Cache.Set(ctx, key, value, ttl)
}
func (c selectiveFailureCache) Increment(ctx context.Context, key string) (int64, error) {
	if c.failIncrement {
		return 0, errCacheDown
	}
	return c.Cache.Increment(ctx, key)
}

func TestCachedSemanticAuthorizerSelectiveCacheFailuresUseDirectDecision(t *testing.T) {
	for _, test := range []struct {
		name  string
		cache selectiveFailureCache
	}{
		{name: "decision get", cache: selectiveFailureCache{Cache: cache.NewMemory(100), failDecisionGet: true}},
		{name: "decision set", cache: selectiveFailureCache{Cache: cache.NewMemory(100), failSet: true}},
	} {
		t.Run(test.name, func(t *testing.T) {
			inner := newCountingSemanticAuthorizer()
			request := canonicalCheckRequest()
			inner.setAllowed(request, true)
			authorizer := NewCachedSemanticAuthorizer(inner, test.cache, "redis", time.Minute)
			for range 2 {
				allowed, err := authorizer.Check(context.Background(), request)
				if err != nil || !allowed {
					t.Fatalf("Check = %t, %v; want direct allow", allowed, err)
				}
			}
			if checks, _ := inner.counts(); checks != 2 {
				t.Fatalf("inner checks = %d, want direct fallback on every call", checks)
			}
		})
	}
}

type failingV2Writer struct {
	*countingStore
	err error
}

func (s *failingV2Writer) AuthorizationModelVersion() string { return ModelV2Version }
func (s *failingV2Writer) WriteTuples(context.Context, []Tuple) error {
	s.writes++
	return s.err
}
func (s *failingV2Writer) DeleteTuples(context.Context, []Tuple) error {
	s.deletes++
	return s.err
}

func TestScopedWriterOpenFGAFailureDoesNotInvalidate(t *testing.T) {
	want := errors.New("OpenFGA write failed")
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
			backend := cache.NewMemory(100)
			store := &failingV2Writer{countingStore: newCountingStore(), err: want}
			invalidating := NewInvalidatingStore(store, backend, "memory")
			if err := operation.call(invalidating); !errors.Is(err, want) {
				t.Fatalf("operation error = %v, want %v", err, want)
			}
			for _, key := range []string{organizationGenerationKey("org:acme"), platformBreakGlassGenerationKey} {
				if _, hit, err := backend.Get(context.Background(), key); err != nil || hit {
					t.Fatalf("generation %q exists after failed write: hit=%t err=%v", key, hit, err)
				}
			}
		})
	}
}

func TestScopedWriterIncrementFailureDoesNotFailWrite(t *testing.T) {
	inner := newCountingStore()
	store := &releaseCountingStore{countingStore: inner, release: ModelV2Version}
	backend := selectiveFailureCache{Cache: cache.NewMemory(100), failIncrement: true}
	invalidating := NewInvalidatingStore(store, backend, "redis")
	if err := invalidating.WriteTuplesForOrganization(context.Background(), "org:acme", []Tuple{{}}); err != nil {
		t.Fatalf("OpenFGA write failed because invalidation failed: %v", err)
	}
	if inner.writes != 1 {
		t.Fatalf("inner writes = %d, want 1", inner.writes)
	}
}
