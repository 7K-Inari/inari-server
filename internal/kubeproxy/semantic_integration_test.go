//go:build integration

package kubeproxy

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/cache"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/types"
)

func TestSemanticKubectlCheckIsFreshAfterRevocationWithRedis(t *testing.T) {
	ctx := context.Background()
	endpoint, err := testutil.SharedOpenFGA(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	if !strings.HasPrefix(endpoint, "http://") && !strings.HasPrefix(endpoint, "https://") {
		endpoint = "http://" + endpoint
	}
	storeName := fmt.Sprintf("semantic-kubeproxy-%d", time.Now().UnixNano())
	fga, err := authz.NewOpenFGAStoreV2(ctx, endpoint, storeName)
	if err != nil {
		t.Fatal(err)
	}
	redisEndpoint, err := testutil.SharedRedis(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	redisCache, err := cache.NewRedis("redis://" + redisEndpoint + "/0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = redisCache.Close(context.Background()) })
	invalidating := authz.NewInvalidatingStore(fga, redisCache, "redis")
	resolver, err := authz.NewOrganizationStoreResolver(fga)
	if err != nil {
		t.Fatal(err)
	}
	semantic, err := authz.NewSemanticAuthorizer(resolver, redisCache, "redis", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	orgID := fmt.Sprintf("org:kubectl-%d", time.Now().UnixNano())
	org := &types.Organization{ID: orgID, Slug: "acme"}
	checker, err := NewSemanticChecker(
		kubeSemanticTenantFunc(func(context.Context, string) (*types.Organization, error) { return org, nil }),
		kubeSemanticClusterFunc(func(_ context.Context, id string) (*types.Cluster, error) {
			return &types.Cluster{ID: id, OrgID: orgID}, nil
		}),
		semantic,
	)
	if err != nil {
		t.Fatal(err)
	}
	tuple := authz.Tuple{User: "user:user-1", Relation: "allow_clusters_kubectl", Object: "cluster:abc"}
	if err := invalidating.WriteTuplesForOrganization(ctx, authz.OrgID(orgID), []authz.Tuple{tuple}); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 2; index++ {
		allowed, err := checker.Check(ctx, "acme", "user-1", "cluster:abc")
		if err != nil || !allowed {
			t.Fatalf("fresh Check %d = %t, %v", index, allowed, err)
		}
	}
	if err := invalidating.DeleteTuplesForOrganization(ctx, authz.OrgID(orgID), []authz.Tuple{tuple}); err != nil {
		t.Fatal(err)
	}
	allowed, err := checker.Check(ctx, "acme", "user-1", "cluster:abc")
	if err != nil || allowed {
		t.Fatalf("Check immediately after revocation = %t, %v; want false,nil", allowed, err)
	}
}
