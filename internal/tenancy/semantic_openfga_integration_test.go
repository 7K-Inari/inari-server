//go:build integration

package tenancy_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/orgauth"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/types"
)

type semanticOrgTenantFunc func(ctx context.Context, slug string) (*types.Organization, error)

func (f semanticOrgTenantFunc) GetTenant(ctx context.Context, slug string) (*types.Organization, error) {
	return f(ctx, slug)
}

func TestSemanticOrganizationResolverAgainstOpenFGA(t *testing.T) {
	ctx := context.Background()
	endpoint, err := testutil.SharedOpenFGA(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	if !strings.HasPrefix(endpoint, "http://") && !strings.HasPrefix(endpoint, "https://") {
		endpoint = "http://" + endpoint
	}
	storeName := fmt.Sprintf("semantic-orgauth-%d", time.Now().UnixNano())
	fga, err := authz.NewOpenFGAStoreV2(ctx, endpoint, storeName)
	if err != nil {
		t.Fatal(err)
	}
	orgID := "org:acme"
	tuple := authz.Tuple{User: "user:user-1", Relation: "allow_organization_read", Object: "organization:acme"}
	if err := fga.WriteTuples(ctx, []authz.Tuple{tuple}); err != nil {
		t.Fatal(err)
	}
	resolver, err := authz.NewOrganizationStoreResolver(fga)
	if err != nil {
		t.Fatal(err)
	}
	semantic, err := authz.NewDirectSemanticAuthorizer(resolver)
	if err != nil {
		t.Fatal(err)
	}
	tenants := semanticOrgTenantFunc(func(context.Context, string) (*types.Organization, error) {
		return &types.Organization{ID: orgID, Slug: "acme"}, nil
	})
	member := &authn.Identity{Subject: "user-1", Organizations: []string{"acme"}}
	router, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), fixedValidator{id: member}, readyOK{})
	huma.Register(api, huma.Operation{OperationID: "integrationSemanticOrgauth", Method: http.MethodGet, Path: "/api/v1/integration-semantic-orgauth", Security: httpserver.SecurityRequirement()},
		func(ctx context.Context, _ *struct{}) (*struct{}, error) {
			_, _, err := orgauth.AuthorizeSemantic(ctx, tenants, semantic, "acme", "organization.read")
			return &struct{}{}, err
		})
	request := func() int {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/integration-semantic-orgauth", nil)
		req.Header.Set("Authorization", "Bearer test")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec.Code
	}
	if status := request(); status != http.StatusNoContent {
		t.Fatalf("initial semantic organization read = %d, want 204", status)
	}
	if err := fga.DeleteTuples(ctx, []authz.Tuple{tuple}); err != nil {
		t.Fatal(err)
	}
	if status := request(); status != http.StatusForbidden {
		t.Errorf("semantic organization read after revocation = %d, want 403", status)
	}
}
