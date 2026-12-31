package clusterregistry

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/types"
)

type clusterSemanticRecorder struct {
	allowed bool
	err     error
	checks  []authz.CheckRequest
	batches []authz.BatchCheckRequest
}

func (a *clusterSemanticRecorder) Check(_ context.Context, request authz.CheckRequest) (bool, error) {
	a.checks = append(a.checks, request)
	return a.allowed, a.err
}

func (a *clusterSemanticRecorder) BatchCheck(_ context.Context, request authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
	a.batches = append(a.batches, request)
	out := make([]authz.BatchCheckDecision, 0, len(request.Candidates))
	for _, candidate := range request.Candidates {
		out = append(out, authz.BatchCheckDecision{Resource: candidate, Allowed: a.allowed})
	}
	return out, a.err
}

type clusterTenantResolverFunc func(ctx context.Context, slug string) (*types.Organization, error)

func (f clusterTenantResolverFunc) GetTenant(ctx context.Context, slug string) (*types.Organization, error) {
	return f(ctx, slug)
}

type semanticClusterValidator struct{ id *authn.Identity }

func (v semanticClusterValidator) Validate(context.Context, string) (*authn.Identity, error) {
	return v.id, nil
}

type semanticClusterReady struct{}

func (semanticClusterReady) Ping(context.Context) error { return nil }

func TestSemanticClusterRequest(t *testing.T) {
	request, err := semanticClusterRequest("org:acme", "user-1", "cluster-1", "clusters.kubectl")
	if err != nil {
		t.Fatal(err)
	}
	want := authz.CheckRequest{OrgID: "org:acme", Subject: authz.Subject{OrgID: "org:acme", UserID: "user-1"}, Action: "clusters.kubectl", Resource: authz.ResourceRef{OrgID: "org:acme", Kind: "cluster", ID: "cluster-1"}}
	if request != want {
		t.Errorf("request = %#v, want %#v", request, want)
	}
	for _, tc := range []struct{ orgID, subject, clusterID, action string }{
		{"acme", "user-1", "cluster-1", "clusters.kubectl"},
		{"org:acme", "user:user-1", "cluster-1", "clusters.kubectl"},
		{"org:acme", "user-1", "cluster:cluster:cluster-1", "clusters.kubectl"},
		{"org:acme", "user-1", "cluster-1", "organization.read"},
	} {
		if _, err := semanticClusterRequest(tc.orgID, tc.subject, tc.clusterID, authz.Action(tc.action)); err == nil {
			t.Errorf("invalid request accepted: %+v", tc)
		}
	}
}

func TestSemanticClusterAccessUsesExactControlPlaneActions(t *testing.T) {
	org := &types.Organization{ID: "org:acme", Slug: "acme"}
	az := &clusterSemanticRecorder{allowed: true}
	access := &semanticClusterAccess{
		tenants: clusterTenantResolverFunc(func(context.Context, string) (*types.Organization, error) { return org, nil }),
		authz:   az,
		getCluster: func(_ context.Context, id string) (*types.Cluster, error) {
			return &types.Cluster{ID: id, OrgID: org.ID}, nil
		},
	}
	member := &authn.Identity{Subject: "user-1", Organizations: []string{"acme"}}
	router, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), semanticClusterValidator{id: member}, semanticClusterReady{})
	huma.Register(api, huma.Operation{OperationID: "semanticClusterActions", Method: http.MethodGet, Path: "/api/v1/semantic-cluster-actions", Security: httpserver.SecurityRequirement()},
		func(ctx context.Context, _ *struct{}) (*struct{}, error) {
			for _, call := range []func(context.Context, string, string) (*types.Organization, *authn.Identity, error){access.Read, access.Cordon, access.Decommission, access.Review, access.Confirm, access.Manage} {
				if _, _, err := call(ctx, "acme", "cluster-1"); err != nil {
					return nil, err
				}
			}
			if _, _, err := access.Register(ctx, "acme", ""); err != nil {
				return nil, err
			}
			return &struct{}{}, nil
		})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/semantic-cluster-actions", nil)
	req.Header.Set("Authorization", "Bearer test")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	wantActions := []authz.Action{"clusters.clusters.read", "clusters.clusters.cordon", "clusters.clusters.decommission", "clusters.access_grants.review", "clusters.access_grants.confirm", "clusters.access_grants.manage", "clusters.register"}
	if len(az.checks) != len(wantActions) {
		t.Fatalf("checks = %#v", az.checks)
	}
	for index, action := range wantActions {
		request := az.checks[index]
		if request.Action != action || request.OrgID != authz.OrgID(org.ID) || request.Subject.OrgID != authz.OrgID(org.ID) || request.Resource.OrgID != authz.OrgID(org.ID) {
			t.Errorf("check %d = %#v", index, request)
		}
		if index < 6 && (request.Resource.Kind != "cluster" || request.Resource.ID != "cluster-1") {
			t.Errorf("exact check %d = %#v", index, request)
		}
		if index == 6 && request.Resource.Kind != "organization" {
			t.Errorf("register check = %#v", request)
		}
	}
}

func TestSemanticClusterAccessRejectsCrossOrgClusterBeforeCheck(t *testing.T) {
	org := &types.Organization{ID: "org:acme", Slug: "acme"}
	az := &clusterSemanticRecorder{allowed: true}
	access := &semanticClusterAccess{
		tenants: clusterTenantResolverFunc(func(context.Context, string) (*types.Organization, error) { return org, nil }),
		authz:   az,
		getCluster: func(context.Context, string) (*types.Cluster, error) {
			return &types.Cluster{ID: "cluster-1", OrgID: "org:other"}, nil
		},
	}
	member := &authn.Identity{Subject: "user-1", Organizations: []string{"acme"}}
	router, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), semanticClusterValidator{id: member}, semanticClusterReady{})
	var gotErr error
	huma.Register(api, huma.Operation{OperationID: "semanticCrossOrgCluster", Method: http.MethodGet, Path: "/api/v1/semantic-cross-org-cluster", Security: httpserver.SecurityRequirement()},
		func(ctx context.Context, _ *struct{}) (*struct{}, error) {
			_, _, gotErr = access.Read(ctx, "acme", "cluster-1")
			return &struct{}{}, gotErr
		})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/semantic-cross-org-cluster", nil)
	req.Header.Set("Authorization", "Bearer test")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound || gotErr == nil {
		t.Fatalf("status=%d error=%v, want cross-org not found", rec.Code, gotErr)
	}
	if len(az.checks) != 0 {
		t.Errorf("cross-org cluster reached semantic backend: %#v", az.checks)
	}
}

func TestSemanticClusterListPageRejectsLegacyService(t *testing.T) {
	svc := &Service{}
	if _, err := svc.ListClusterPage(context.Background(), "org:acme", "user-1", nil, 100); err == nil {
		t.Fatal("legacy service accepted semantic cluster page")
	}
}
