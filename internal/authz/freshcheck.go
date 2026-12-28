package authz

import (
	"context"
	"fmt"
	"time"

	"github.com/7K-Inari/inari-server/internal/cache"
	"github.com/7K-Inari/inari-server/internal/metrics"
)

// FreshCheckAuthorizer routes only explicitly sensitive relations around the cache.
type FreshCheckAuthorizer struct {
	cached    Authorizer
	fresh     Authorizer
	relations map[string]struct{}
}

func NewFreshCheckAuthorizer(cached, fresh Authorizer, relations ...string) *FreshCheckAuthorizer {
	set := make(map[string]struct{}, len(relations))
	for _, relation := range relations {
		set[relation] = struct{}{}
	}
	return &FreshCheckAuthorizer{cached: cached, fresh: fresh, relations: set}
}

func (a *FreshCheckAuthorizer) Check(ctx context.Context, user, relation, object string) (bool, error) {
	if _, sensitive := a.relations[relation]; !sensitive {
		return a.cached.Check(ctx, user, relation, object)
	}
	started := time.Now()
	allowed, err := a.fresh.Check(ctx, user, relation, object)
	metrics.ObserveFGACheck(ctx, time.Since(started), checkResult(allowed, err), false)
	return allowed, err
}

func (a *FreshCheckAuthorizer) ListObjects(ctx context.Context, user, relation, objectType string) ([]string, error) {
	return a.cached.ListObjects(ctx, user, relation, objectType)
}

// RegistryFreshCheckAuthorizer routes sensitive semantic actions directly to OpenFGA.
type RegistryFreshCheckAuthorizer struct {
	cached    SemanticAuthorizer
	fresh     SemanticAuthorizer
	sensitive map[Action]struct{}
}

// NewSemanticAuthorizer builds the safe V2 composition: direct OpenFGA,
// organization-scoped caching for ordinary actions, and registry-driven fresh
// checks for every sensitive action.
func NewSemanticAuthorizer(resolver *OrganizationStoreResolver, cacheBackend cache.Cache, backend string, ttl time.Duration) (SemanticAuthorizer, error) {
	direct, err := NewDirectSemanticAuthorizer(resolver)
	if err != nil {
		return nil, err
	}
	cached := NewCachedSemanticAuthorizer(direct, cacheBackend, backend, ttl)
	return NewRegistryFreshCheckAuthorizer(cached, direct), nil
}

func NewRegistryFreshCheckAuthorizer(cached, fresh SemanticAuthorizer) *RegistryFreshCheckAuthorizer {
	sensitive := make(map[Action]struct{})
	for _, action := range CanonicalActionRegistry().Actions() {
		if action.Class == ActionClassIdentity && action.Sensitive {
			sensitive[Action(action.ID)] = struct{}{}
		}
	}
	return &RegistryFreshCheckAuthorizer{cached: cached, fresh: fresh, sensitive: sensitive}
}

func (a *RegistryFreshCheckAuthorizer) Check(ctx context.Context, request CheckRequest) (bool, error) {
	if _, err := canonicalSemanticCheckTuple(request); err != nil {
		return false, err
	}
	if a == nil {
		return false, fmt.Errorf("authz: registry fresh semantic authorizer is not configured")
	}
	if _, sensitive := a.sensitive[request.Action]; !sensitive {
		if a.cached == nil {
			return false, fmt.Errorf("authz: cached semantic authorizer is not configured")
		}
		return a.cached.Check(ctx, request)
	}
	if a.fresh == nil {
		return false, fmt.Errorf("authz: fresh semantic authorizer is not configured")
	}
	started := time.Now()
	allowed, err := a.fresh.Check(ctx, request)
	metrics.ObserveFGACheck(ctx, time.Since(started), checkResult(allowed, err), false)
	return allowed, err
}

func (a *RegistryFreshCheckAuthorizer) BatchCheck(ctx context.Context, request BatchCheckRequest) ([]BatchCheckDecision, error) {
	if a == nil || a.fresh == nil {
		return nil, fmt.Errorf("authz: fresh semantic BatchCheck is not configured")
	}
	return a.fresh.BatchCheck(ctx, request)
}

var _ SemanticAuthorizer = (*RegistryFreshCheckAuthorizer)(nil)
