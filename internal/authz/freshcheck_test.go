package authz

import (
	"context"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/cache"
)

type freshCheckStore struct {
	allowed bool
	calls   int
}

func (s *freshCheckStore) Check(context.Context, string, string, string) (bool, error) {
	s.calls++
	return s.allowed, nil
}
func (s *freshCheckStore) ListObjects(context.Context, string, string, string) ([]string, error) {
	return nil, nil
}
func (s *freshCheckStore) ReadTuples(context.Context, string, string) ([]Tuple, error) {
	return nil, nil
}
func (s *freshCheckStore) WriteTuples(context.Context, []Tuple) error  { return nil }
func (s *freshCheckStore) DeleteTuples(context.Context, []Tuple) error { return nil }

func TestFreshCheckAuthorizerRelationAllowlist(t *testing.T) {
	ctx := context.Background()
	for _, relation := range []string{
		RelationTenantAdmin,
		RelationOrgCreator,
		RelationTenantIdentityManage,
		RelationExtensionsManage,
	} {
		t.Run(relation, func(t *testing.T) {
			cachedStore := &freshCheckStore{allowed: false}
			freshStore := &freshCheckStore{allowed: true}
			cached := NewCachedAuthorizer(NewAuthorizer(cachedStore), cache.NewMemory(32), "memory", time.Minute)
			az := NewFreshCheckAuthorizer(cached, NewAuthorizer(freshStore), RelationTenantAdmin, RelationOrgCreator, RelationTenantIdentityManage, RelationExtensionsManage)
			allowed, err := az.Check(ctx, "user:u", relation, "organization:o")
			if err != nil || !allowed {
				t.Fatalf("fresh Check = %t, %v; want direct allow", allowed, err)
			}
			if freshStore.calls != 1 || cachedStore.calls != 0 {
				t.Fatalf("fresh/cached calls = %d/%d, want 1/0", freshStore.calls, cachedStore.calls)
			}
		})
	}
}

func TestFreshCheckAuthorizerRetainsOrdinaryCache(t *testing.T) {
	ctx := context.Background()
	store := &freshCheckStore{allowed: false}
	cached := NewCachedAuthorizer(NewAuthorizer(store), cache.NewMemory(32), "memory", time.Minute)
	fresh := &freshCheckStore{allowed: true}
	az := NewFreshCheckAuthorizer(cached, NewAuthorizer(fresh), RelationTenantAdmin)

	for i := 0; i < 2; i++ {
		allowed, err := az.Check(ctx, "user:u", RelationTenantRead, "organization:o")
		if err != nil || allowed {
			t.Fatalf("cached Check %d = %t, %v; want cached denial", i+1, allowed, err)
		}
	}
	if store.calls != 1 || fresh.calls != 0 {
		t.Fatalf("cached/fresh calls = %d/%d, want 1/0", store.calls, fresh.calls)
	}
	store.allowed = true
	allowed, err := az.Check(ctx, "user:u", RelationTenantRead, "organization:o")
	if err != nil || allowed {
		t.Fatalf("third cached Check = %t, %v; want original cached denial", allowed, err)
	}
	if store.calls != 1 {
		t.Fatalf("ordinary check bypassed cache; calls = %d", store.calls)
	}
}
