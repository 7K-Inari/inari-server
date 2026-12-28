package authz

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/cache"
)

func requireOpaqueGenerationToken(t *testing.T, token string) {
	t.Helper()
	if !strings.HasPrefix(token, "r_") {
		t.Fatalf("generation %q is not an opaque random token", token)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(token, "r_"))
	if err != nil || len(decoded) != 32 {
		t.Fatalf("generation %q does not contain 32 random bytes: %v", token, err)
	}
}

func TestSemanticGenerationStoredTokens(t *testing.T) {
	canonicalZero := base64.RawURLEncoding.EncodeToString(make([]byte, semanticGenerationTokenBytes))
	nonCanonical := canonicalZero[:len(canonicalZero)-1] + "B"
	decoded, err := base64.RawURLEncoding.DecodeString(nonCanonical)
	if err != nil || len(decoded) != semanticGenerationTokenBytes || base64.RawURLEncoding.EncodeToString(decoded) == nonCanonical {
		t.Fatalf("invalid non-canonical fixture %q: decoded=%d err=%v", nonCanonical, len(decoded), err)
	}
	valid, err := newSemanticGenerationToken()
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name  string
		value string
		set   bool
		valid bool
	}{
		{name: "missing"},
		{name: "legacy numeric", value: "12", set: true},
		{name: "wrong length", value: "r_not-a-generation", set: true},
		{name: "same length invalid alphabet", value: semanticGenerationTokenPrefix + strings.Repeat("!", base64.RawURLEncoding.EncodedLen(semanticGenerationTokenBytes)), set: true},
		{name: "non canonical base64url", value: semanticGenerationTokenPrefix + nonCanonical, set: true},
		{name: "valid token remains stable", value: valid, set: true, valid: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			backend := cache.NewMemory(10)
			if test.set {
				if err := backend.Set(ctx, organizationGenerationKey("org:acme"), test.value, 0); err != nil {
					t.Fatal(err)
				}
			}
			inner := newCountingSemanticAuthorizer()
			request := canonicalCheckRequest()
			inner.setAllowed(request, true)
			authorizer := NewCachedSemanticAuthorizer(inner, backend, "memory", time.Minute)
			for range 2 {
				if allowed, err := authorizer.Check(ctx, request); err != nil || !allowed {
					t.Fatalf("Check = %t, %v; want allow", allowed, err)
				}
			}
			generation, hit, err := backend.Get(ctx, organizationGenerationKey(request.OrgID))
			if err != nil || !hit {
				t.Fatalf("generation = %q, hit=%t, err=%v", generation, hit, err)
			}
			requireOpaqueGenerationToken(t, generation)
			if test.valid && generation != test.value {
				t.Fatalf("valid generation changed from %q to %q", test.value, generation)
			}
			if !test.valid && generation == test.value {
				t.Fatalf("invalid generation %q was not rotated", generation)
			}
			if checks, _ := inner.counts(); checks != 1 {
				t.Fatalf("upstream checks = %d, want one direct decision followed by a cache hit", checks)
			}
		})
	}
}

func TestSemanticGenerationLossNeverRestoresEarlierDecision(t *testing.T) {
	ctx := context.Background()
	backend := cache.NewMemory(100)
	inner := newCountingSemanticAuthorizer()
	request := canonicalCheckRequest()
	inner.setAllowed(request, true)
	authorizer := NewCachedSemanticAuthorizer(inner, backend, "memory", time.Minute)
	store := &releaseCountingStore{countingStore: newCountingStore(), release: ModelV2Version}
	invalidating := NewInvalidatingStore(store, backend, "memory")
	seenTokens := map[string]struct{}{}
	recordToken := func() string {
		t.Helper()
		token, hit, err := backend.Get(ctx, organizationGenerationKey(request.OrgID))
		if err != nil || !hit {
			t.Fatalf("generation = %q, hit=%t, err=%v", token, hit, err)
		}
		requireOpaqueGenerationToken(t, token)
		if _, duplicate := seenTokens[token]; duplicate {
			t.Fatalf("generation token %q was reused", token)
		}
		seenTokens[token] = struct{}{}
		return token
	}

	if allowed, err := authorizer.Check(ctx, request); err != nil || !allowed {
		t.Fatalf("prime Check = %t, %v; want allow", allowed, err)
	}
	recordToken()
	for cycle := 0; cycle < 3; cycle++ {
		if err := invalidating.WriteTuplesForOrganization(ctx, request.OrgID, []Tuple{{}}); err != nil {
			t.Fatal(err)
		}
		inner.setAllowed(request, true)
		if allowed, err := authorizer.Check(ctx, request); err != nil || !allowed {
			t.Fatalf("cycle %d grant Check = %t, %v; want fresh allow", cycle, allowed, err)
		}
		recordToken()

		if err := invalidating.DeleteTuplesForOrganization(ctx, request.OrgID, []Tuple{{}}); err != nil {
			t.Fatal(err)
		}
		inner.setAllowed(request, false)
		recordToken()
		if err := backend.Delete(ctx, organizationGenerationKey(request.OrgID)); err != nil {
			t.Fatal(err)
		}
		if allowed, err := authorizer.Check(ctx, request); err != nil || allowed {
			t.Fatalf("cycle %d Check after generation loss = %t, %v; want fresh deny", cycle, allowed, err)
		}
		recordToken()
	}
	checks, _ := inner.counts()
	if checks != 7 {
		t.Fatalf("upstream checks = %d, want 7 fresh decisions", checks)
	}
}

type generationInitBarrierCache struct {
	cache.Cache
	target      int
	ready       chan struct{}
	mu          sync.Mutex
	initialized bool
	tokens      []string
}

func (c *generationInitBarrierCache) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	if strings.Contains(key, ":gen:") {
		c.mu.Lock()
		if !c.initialized {
			c.tokens = append(c.tokens, value)
			if len(c.tokens) == c.target {
				c.initialized = true
				close(c.ready)
			}
			c.mu.Unlock()
			select {
			case <-c.ready:
			case <-ctx.Done():
				return ctx.Err()
			}
		} else {
			c.mu.Unlock()
		}
	}
	return c.Cache.Set(ctx, key, value, ttl)
}

func (c *generationInitBarrierCache) initialTokens() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.tokens...)
}

func TestSemanticGenerationConcurrentColdInitializationAndLoss(t *testing.T) {
	const callers = 8
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	backend := &generationInitBarrierCache{Cache: cache.NewMemory(100), target: callers, ready: make(chan struct{})}
	inner := newCountingSemanticAuthorizer()
	request := canonicalCheckRequest()
	inner.setAllowed(request, true)
	authorizer := NewCachedSemanticAuthorizer(inner, backend, "memory", time.Minute)

	var wait sync.WaitGroup
	errCh := make(chan error, callers)
	for range callers {
		wait.Add(1)
		go func() {
			defer wait.Done()
			allowed, err := authorizer.Check(ctx, request)
			if err != nil {
				errCh <- err
				return
			}
			if !allowed {
				errCh <- errors.New("ordinary Check denied")
			}
		}()
	}
	wait.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	tokens := backend.initialTokens()
	if len(tokens) != callers {
		t.Fatalf("concurrent cold initialization wrote %d generations, want %d", len(tokens), callers)
	}
	unique := make(map[string]struct{}, len(tokens))
	for _, token := range tokens {
		requireOpaqueGenerationToken(t, token)
		if _, duplicate := unique[token]; duplicate {
			t.Fatalf("concurrent initializer reused token %q", token)
		}
		unique[token] = struct{}{}
	}
	checks, _ := inner.counts()
	if checks != callers {
		t.Fatalf("cold initialization upstream checks = %d, want %d", checks, callers)
	}
	current, hit, err := backend.Get(ctx, organizationGenerationKey(request.OrgID))
	if err != nil || !hit {
		t.Fatalf("current generation = %q, hit=%t, err=%v", current, hit, err)
	}
	if _, ok := unique[current]; !ok {
		t.Fatalf("current generation %q did not come from an initializer", current)
	}
	if allowed, err := authorizer.Check(ctx, request); err != nil || !allowed {
		t.Fatalf("post-convergence Check = %t, %v", allowed, err)
	}
	checks, _ = inner.counts()
	if checks != callers {
		t.Fatalf("post-convergence Check was not cached: upstream calls = %d", checks)
	}

	if err := backend.Delete(ctx, organizationGenerationKey(request.OrgID)); err != nil {
		t.Fatal(err)
	}
	if allowed, err := authorizer.Check(ctx, request); err != nil || !allowed {
		t.Fatalf("Check after generation loss = %t, %v", allowed, err)
	}
	recovered, hit, err := backend.Get(ctx, organizationGenerationKey(request.OrgID))
	if err != nil || !hit {
		t.Fatalf("recovered generation = %q, hit=%t, err=%v", recovered, hit, err)
	}
	requireOpaqueGenerationToken(t, recovered)
	if _, reused := unique[recovered]; reused {
		t.Fatalf("generation loss restored earlier token %q", recovered)
	}
	checks, _ = inner.counts()
	if checks != callers+1 {
		t.Fatalf("generation loss did not force a fresh decision: upstream calls = %d", checks)
	}
}

type firstGenerationSetBlockCache struct {
	cache.Cache
	started chan struct{}
	release chan struct{}
	mu      sync.Mutex
	tokens  []string
}

func (c *firstGenerationSetBlockCache) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	if strings.Contains(key, ":gen:") {
		c.mu.Lock()
		c.tokens = append(c.tokens, value)
		first := len(c.tokens) == 1
		c.mu.Unlock()
		if first {
			close(c.started)
			select {
			case <-c.release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	return c.Cache.Set(ctx, key, value, ttl)
}

func (c *firstGenerationSetBlockCache) generationTokens() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.tokens...)
}

func TestSemanticGenerationInitializationRacingMutationUsesFreshDecision(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	backend := &firstGenerationSetBlockCache{Cache: cache.NewMemory(100), started: make(chan struct{}), release: make(chan struct{})}
	inner := newCountingSemanticAuthorizer()
	request := canonicalCheckRequest()
	inner.setAllowed(request, true)
	authorizer := NewCachedSemanticAuthorizer(inner, backend, "memory", time.Minute)
	type result struct {
		allowed bool
		err     error
	}
	finished := make(chan result, 1)
	go func() {
		allowed, err := authorizer.Check(ctx, request)
		finished <- result{allowed: allowed, err: err}
	}()
	select {
	case <-backend.started:
	case <-ctx.Done():
		t.Fatalf("cold initialization did not reach generation Set: %v", ctx.Err())
	}

	inner.setAllowed(request, false)
	store := &releaseCountingStore{countingStore: newCountingStore(), release: ModelV2Version}
	invalidating := NewInvalidatingStore(store, backend, "memory")
	if err := invalidating.WriteTuplesForOrganization(ctx, request.OrgID, []Tuple{{}}); err != nil {
		t.Fatal(err)
	}
	close(backend.release)
	got := <-finished
	if got.err != nil || got.allowed {
		t.Fatalf("initialization/mutation race Check = %t, %v; want post-mutation deny", got.allowed, got.err)
	}
	tokens := backend.generationTokens()
	if len(tokens) != 2 {
		t.Fatalf("generation writes = %d, want initializer and mutation", len(tokens))
	}
	for _, token := range tokens {
		requireOpaqueGenerationToken(t, token)
	}
	if tokens[0] == tokens[1] {
		t.Fatal("initializer and mutation reused a generation token")
	}
	current, _, err := backend.Get(ctx, organizationGenerationKey(request.OrgID))
	if err != nil {
		t.Fatal(err)
	}
	if current != tokens[0] {
		t.Fatalf("current generation = %q, want delayed initializer token %q", current, tokens[0])
	}
	if allowed, err := authorizer.Check(ctx, request); err != nil || allowed {
		t.Fatalf("cached post-race Check = %t, %v; want deny", allowed, err)
	}
	checks, _ := inner.counts()
	if checks != 1 {
		t.Fatalf("post-race upstream calls = %d, want one fresh decision followed by a cache hit", checks)
	}
}

func TestLegacyInvalidatingStoreRetainsNumericGlobalGeneration(t *testing.T) {
	ctx := context.Background()
	backend := &operationCountingCache{Cache: cache.NewMemory(10)}
	invalidating := NewInvalidatingStore(newCountingStore(), backend, "memory")
	if err := invalidating.WriteTuples(ctx, []Tuple{{}}); err != nil {
		t.Fatal(err)
	}
	if err := invalidating.DeleteTuples(ctx, []Tuple{{}}); err != nil {
		t.Fatal(err)
	}
	generation, hit, err := backend.Get(ctx, pepGenerationKey)
	if err != nil || !hit || generation != "2" {
		t.Fatalf("legacy generation = %q, hit=%t, err=%v; want numeric 2", generation, hit, err)
	}
	if increments := backend.increments.Load(); increments != 2 {
		t.Fatalf("legacy increments = %d, want 2", increments)
	}
	for _, key := range []string{organizationGenerationKey("org:acme"), platformBreakGlassGenerationKey} {
		if _, hit, err := backend.Get(ctx, key); err != nil || hit {
			t.Fatalf("legacy write touched V2 generation %q: hit=%t err=%v", key, hit, err)
		}
	}
}
