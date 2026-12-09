//go:build integration

package fleetmanager_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/fleetmanager"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/types"
)

type clusterSetHTTPTenantResolver struct{}

func (clusterSetHTTPTenantResolver) GetTenant(_ context.Context, slug string) (*types.Organization, error) {
	if slug != "acme" {
		return nil, tenancy.ErrOrgNotFound
	}
	return &types.Organization{ID: "org:1", Slug: "acme", Status: types.OrgStatusActive}, nil
}

type clusterSetHTTPAuthorizer struct{}

func (clusterSetHTTPAuthorizer) Check(_ context.Context, _, _ string, object string) (bool, error) {
	return object == authz.OrgObject("org:1"), nil
}

func (clusterSetHTTPAuthorizer) ListObjects(context.Context, string, string, string) ([]string, error) {
	return nil, nil
}

type clusterSetHTTPValidator struct{}

func (clusterSetHTTPValidator) Validate(context.Context, string) (*authn.Identity, error) {
	return &authn.Identity{Subject: "user-1", Organizations: []string{"acme"}}, nil
}

func TestCreateClusterSetDuplicateNameHTTPConflict(t *testing.T) {
	svc, _, _, database := itSetup(t)
	router, api := httpserver.NewRouter(
		slog.New(slog.NewTextHandler(io.Discard, nil)), clusterSetHTTPValidator{}, database,
	)
	fleetmanager.NewHandler(svc, clusterSetHTTPTenantResolver{}, clusterSetHTTPAuthorizer{}).RegisterRoutes(api)
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)

	create := func() (int, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, server.URL+"/api/v1/tenants/acme/cluster-sets",
			strings.NewReader(`{"name":"canary","labelSelector":{"env":"canary"}}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer good")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(body)
	}

	if status, body := create(); status != http.StatusOK {
		t.Fatalf("first create status = %d, want 200; body = %s", status, body)
	}
	status, body := create()
	if status != http.StatusConflict {
		t.Fatalf("duplicate create status = %d, want 409; body = %s", status, body)
	}
	if !strings.Contains(body, "cluster set name already exists in tenant") {
		t.Errorf("duplicate response does not contain public conflict detail: %s", body)
	}
	if strings.Contains(body, "SQLSTATE") || strings.Contains(body, "cluster_sets_org_id_name_key") {
		t.Errorf("duplicate response leaks database internals: %s", body)
	}

	var count int
	if err := database.Pool.QueryRow(context.Background(),
		`SELECT count(*) FROM cluster_sets WHERE org_id = 'org:1' AND name = 'canary'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Errorf("stored cluster sets = %d, want exactly one", count)
	}
}
