package authz

import (
	"context"
	"time"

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
