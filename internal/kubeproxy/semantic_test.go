package kubeproxy

import (
	"context"
	"errors"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/types"
)

type kubeSemanticTenantFunc func(ctx context.Context, slug string) (*types.Organization, error)

func (f kubeSemanticTenantFunc) GetTenant(ctx context.Context, slug string) (*types.Organization, error) {
	return f(ctx, slug)
}

type kubeSemanticClusterFunc func(ctx context.Context, id string) (*types.Cluster, error)

func (f kubeSemanticClusterFunc) GetCluster(ctx context.Context, id string) (*types.Cluster, error) {
	return f(ctx, id)
}

type kubeSemanticRecorder struct {
	allowed bool
	err     error
	checks  []authz.CheckRequest
	batches int
}

func (a *kubeSemanticRecorder) Check(_ context.Context, request authz.CheckRequest) (bool, error) {
	a.checks = append(a.checks, request)
	return a.allowed, a.err
}

func (a *kubeSemanticRecorder) BatchCheck(context.Context, authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
	a.batches++
	return nil, errors.New("unexpected BatchCheck")
}

func TestSemanticCheckerUsesCanonicalFreshClusterRequests(t *testing.T) {
	org := &types.Organization{ID: "org:acme", Slug: "acme"}
	az := &kubeSemanticRecorder{allowed: true}
	checker, err := NewSemanticChecker(
		kubeSemanticTenantFunc(func(context.Context, string) (*types.Organization, error) { return org, nil }),
		kubeSemanticClusterFunc(func(_ context.Context, id string) (*types.Cluster, error) {
			return &types.Cluster{ID: id, OrgID: org.ID}, nil
		}),
		az,
	)
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 2; index++ {
		allowed, err := checker.Check(context.Background(), "acme", "user-1", "cluster:abc")
		if err != nil || !allowed {
			t.Fatalf("Check %d = %t, %v", index, allowed, err)
		}
	}
	want := authz.CheckRequest{OrgID: "org:acme", Subject: authz.Subject{OrgID: "org:acme", UserID: "user-1"}, Action: "clusters.kubectl", Resource: authz.ResourceRef{OrgID: "org:acme", Kind: "cluster", ID: "abc"}}
	if len(az.checks) != 2 || az.checks[0] != want || az.checks[1] != want || az.batches != 0 {
		t.Errorf("checks = %#v, batches=%d; want two %#v", az.checks, az.batches, want)
	}
}

func TestSemanticCheckerRejectsCrossOrgClusterBeforeCheck(t *testing.T) {
	az := &kubeSemanticRecorder{allowed: true}
	checker, err := NewSemanticChecker(
		kubeSemanticTenantFunc(func(context.Context, string) (*types.Organization, error) {
			return &types.Organization{ID: "org:acme", Slug: "acme"}, nil
		}),
		kubeSemanticClusterFunc(func(context.Context, string) (*types.Cluster, error) {
			return &types.Cluster{ID: "cluster:abc", OrgID: "org:other"}, nil
		}),
		az,
	)
	if err != nil {
		t.Fatal(err)
	}
	allowed, err := checker.Check(context.Background(), "acme", "user-1", "cluster:abc")
	if err != nil || allowed {
		t.Fatalf("cross-org Check = %t, %v; want false,nil", allowed, err)
	}
	if len(az.checks) != 0 {
		t.Errorf("cross-org request reached semantic backend: %#v", az.checks)
	}
}

func TestNewSemanticProxyHandlerSelectsSemanticAuthorization(t *testing.T) {
	az := &kubeSemanticRecorder{allowed: true}
	checker, err := NewSemanticChecker(
		kubeSemanticTenantFunc(func(context.Context, string) (*types.Organization, error) {
			return &types.Organization{ID: "org:acme", Slug: "acme"}, nil
		}),
		kubeSemanticClusterFunc(func(_ context.Context, id string) (*types.Cluster, error) {
			return &types.Cluster{ID: id, OrgID: "org:acme"}, nil
		}),
		az,
	)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewSemanticProxyHandler(ProxyConfig{}, checker)
	if err != nil {
		t.Fatal(err)
	}
	allowed, err := handler.authorize(context.Background(), "acme", "user-1", "cluster:abc")
	if err != nil || !allowed {
		t.Fatalf("semantic authorize = %t, %v", allowed, err)
	}
	if len(az.checks) != 1 {
		t.Errorf("checks = %d, want one typed check", len(az.checks))
	}
	if _, err := NewSemanticProxyHandler(ProxyConfig{}, nil); err == nil {
		t.Fatal("nil semantic checker accepted")
	}
}
