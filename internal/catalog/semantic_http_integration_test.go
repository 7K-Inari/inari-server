//go:build integration

package catalog

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/capabilities"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/7K-Inari/inari-server/internal/types"
)

type semanticHTTPValidator struct{}

func (semanticHTTPValidator) Validate(_ context.Context, token string) (*authn.Identity, error) {
	switch token {
	case "member":
		return &authn.Identity{Subject: "user-a", Organizations: []string{"a"}}, nil
	case "outsider":
		return &authn.Identity{Subject: "user-b", Organizations: []string{"b"}}, nil
	default:
		return nil, errors.New("invalid token")
	}
}

type semanticHTTPTenants map[string]*types.Organization

func (t semanticHTTPTenants) GetTenant(_ context.Context, slug string) (*types.Organization, error) {
	if org := t[slug]; org != nil {
		return org, nil
	}
	return nil, tenancy.ErrOrgNotFound
}

func TestSemanticCatalogHTTPMembershipOrganizationAndBoundedPages(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES ('org:a','a','A','kc-a');
		INSERT INTO catalog_items(id,source,name,snapshot_present) VALUES
		('global/one','platform','one',TRUE),('global/two','platform','two',TRUE);
		INSERT INTO catalog_item_versions(item_id,version) VALUES ('global/one','1.0.0')`); err != nil {
		t.Fatal(err)
	}
	organizationRead, pinAllowed := true, false
	var pinCheckErr error
	authorizer := &fakeSemanticAuthorizer{}
	authorizer.check = func(request authz.CheckRequest) (bool, error) {
		switch request.Action {
		case "organization.read":
			return organizationRead, nil
		case "catalog.items.pin":
			if pinCheckErr != nil {
				return false, pinCheckErr
			}
			return pinAllowed, nil
		default:
			return true, nil
		}
	}
	authorizer.batch = func(request authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
		decisions := make([]authz.BatchCheckDecision, len(request.Candidates))
		for i, candidate := range request.Candidates {
			decisions[i] = authz.BatchCheckDecision{Resource: candidate, Allowed: true}
		}
		return decisions, nil
	}
	publication := &fakePublicationChecker{published: func(_, _ authz.ResourceRef) (bool, error) { return true, nil }}
	legacy := NewService(database, NewStore(), nil, audit.NewStore(), nil)
	service, err := NewSemanticService(legacy, capabilities.NewStore(), authorizer, publication)
	if err != nil {
		t.Fatal(err)
	}
	router, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), semanticHTTPValidator{}, database)
	NewSemanticHandler(service, semanticHTTPTenants{"a": {ID: "org:a", Slug: "a"}}).RegisterRoutes(api)
	server := httptest.NewServer(router)
	defer server.Close()
	request := func(method, path, token, body string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(raw)
	}

	code, body := request(http.MethodGet, "/api/v1/tenants/a/catalog?limit=1", "member", "")
	if code != http.StatusOK || !strings.Contains(body, `"nextOffset":1`) || strings.Contains(body, `"total"`) {
		t.Fatalf("bounded catalog response = %d %s", code, body)
	}
	if code, _ := request(http.MethodGet, "/api/v1/tenants/a/catalog?limit=1", "outsider", ""); code != http.StatusForbidden {
		t.Fatalf("outsider status = %d, want 403", code)
	}
	if code, _ := request(http.MethodGet, "/api/v1/tenants/a/catalog?limit=1", "", ""); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", code)
	}
	organizationRead = false
	if code, _ := request(http.MethodGet, "/api/v1/tenants/a/catalog?limit=1", "member", ""); code != http.StatusForbidden {
		t.Fatalf("organization semantic denial = %d, want 403", code)
	}
	organizationRead = true
	if code, _ := request(http.MethodGet, "/api/v1/tenants/a/catalog-visibility", "member", ""); code != http.StatusNotFound {
		t.Fatalf("legacy visibility route status = %d, want 404", code)
	}

	code, _ = request(http.MethodPut, "/api/v1/tenants/a/catalog/global/one/pin", "member", `{"version":"1.0.0"}`)
	if code != http.StatusNotFound {
		t.Fatalf("denied per-item pin = %d, want not-found privacy", code)
	}
	var pins int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM catalog_pins`).Scan(&pins); err != nil || pins != 0 {
		t.Fatalf("denied pin persisted %d rows, %v", pins, err)
	}
	pinCheckErr = errors.New("semantic backend secret")
	code, body = request(http.MethodPut, "/api/v1/tenants/a/catalog/global/one/pin", "member", `{"version":"1.0.0"}`)
	if code != http.StatusInternalServerError || strings.Contains(body, "semantic backend secret") {
		t.Fatalf("pin backend failure = %d %s, want generic 500 without internal details", code, body)
	}
	pinCheckErr = nil
	pinAllowed = true
	code, _ = request(http.MethodPut, "/api/v1/tenants/a/catalog/global/one/pin", "member", `{"version":"1.0.0"}`)
	if code != http.StatusNoContent {
		t.Fatalf("authorized pin = %d, want 204", code)
	}
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM catalog_pins`).Scan(&pins); err != nil || pins != 1 {
		t.Fatalf("authorized pin persisted %d rows, %v", pins, err)
	}
}
