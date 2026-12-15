//go:build integration

package tenancy_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/types"
)

type malformedAllowAll struct{}

func (malformedAllowAll) Check(context.Context, string, string, string) (bool, error) {
	return true, nil
}

func (malformedAllowAll) ListObjects(context.Context, string, string, string) ([]string, error) {
	return nil, nil
}

func newMalformedTenantServer(t *testing.T, svc *tenancy.Service, orgs []string) *httptest.Server {
	t.Helper()
	router, api := httpserver.NewRouter(
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		fixedValidator{id: &authn.Identity{Subject: "user-1", Organizations: orgs}}, readyOK{},
	)
	tenancy.NewHandler(svc, malformedAllowAll{}).RegisterRoutes(api)
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	return server
}

func doMalformedTenantRequest(t *testing.T, server *httptest.Server, method, path, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer good")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(raw)
}

func malformedRowCount(t *testing.T, database *db.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := database.Pool.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestTenantDisplayNameControlCharacterReturns400(t *testing.T) {
	t.Run("create", func(t *testing.T) {
		database := setupDB(t)
		idp := newFakeIdP()
		svc := tenancy.NewService(database, idp, tenancy.NewStore(), audit.NewStore())
		server := newMalformedTenantServer(t, svc, nil)

		beforeAudit := malformedRowCount(t, database, `SELECT count(*) FROM audit_events`)
		beforeOutbox := malformedRowCount(t, database, `SELECT count(*) FROM outbox`)
		status, body := doMalformedTenantRequest(t, server, http.MethodPost, "/api/v1/tenants",
			`{"slug":"bad-control","displayName":"Acme\u0000Corp"}`)
		if status != http.StatusBadRequest {
			t.Errorf("control-character displayName status = %d, want 400; body = %s", status, body)
		}
		if !strings.Contains(body, "displayName must not contain control characters") {
			t.Errorf("control-character displayName detail = %s", body)
		}
		for _, marker := range []string{"sqlstate", "22p02", "pgx", "postgres", "keycloak", "invalid json"} {
			if strings.Contains(strings.ToLower(body), marker) {
				t.Errorf("control-character displayName response leaks %q: %s", marker, body)
			}
		}
		if idp.nextID != 0 {
			t.Errorf("Keycloak CreateOrganization calls = %d, want 0", idp.nextID)
		}
		if got := malformedRowCount(t, database, `SELECT count(*) FROM organizations WHERE slug = 'bad-control'`); got != 0 {
			t.Errorf("rejected tenant rows = %d, want 0", got)
		}
		if got := malformedRowCount(t, database, `SELECT count(*) FROM audit_events`); got != beforeAudit {
			t.Errorf("audit rows changed from %d to %d", beforeAudit, got)
		}
		if got := malformedRowCount(t, database, `SELECT count(*) FROM outbox`); got != beforeOutbox {
			t.Errorf("outbox rows changed from %d to %d", beforeOutbox, got)
		}

		beforeValid := idp.nextID
		status, body = doMalformedTenantRequest(t, server, http.MethodPost, "/api/v1/tenants",
			`{"slug":"valid-unicode","displayName":"Acme Café 東京"}`)
		if status != http.StatusOK {
			t.Errorf("valid Unicode displayName status = %d, want 200; body = %s", status, body)
		}
		if idp.nextID != beforeValid+1 {
			t.Errorf("valid create Keycloak calls = %d, want %d", idp.nextID, beforeValid+1)
		}

		status, body = doMalformedTenantRequest(t, server, http.MethodPost, "/api/v1/tenants",
			`{"slug":"empty-name","displayName":""}`)
		if status != http.StatusUnprocessableEntity {
			t.Errorf("empty displayName structural status = %d, want 422; body = %s", status, body)
		}
	})

	t.Run("update", func(t *testing.T) {
		database := setupDB(t)
		idp := newFakeIdP()
		svc := tenancy.NewService(database, idp, tenancy.NewStore(), audit.NewStore())
		org, _, err := svc.CreateTenant(context.Background(), "user-1", "acme", "Acme")
		if err != nil {
			t.Fatal(err)
		}
		server := newMalformedTenantServer(t, svc, []string{"acme"})
		beforeKeycloakDisplay := idp.orgs[org.KeycloakOrgID]
		beforeAudit := malformedRowCount(t, database, `SELECT count(*) FROM audit_events`)
		beforeOutbox := malformedRowCount(t, database, `SELECT count(*) FROM outbox`)

		status, body := doMalformedTenantRequest(t, server, http.MethodPatch, "/api/v1/tenants/acme",
			`{"displayName":"Acme\u0000Corp"}`)
		if status != http.StatusBadRequest {
			t.Errorf("control-character displayName status = %d, want 400; body = %s", status, body)
		}
		if !strings.Contains(body, "displayName must not contain control characters") {
			t.Errorf("control-character displayName detail = %s", body)
		}
		for _, marker := range []string{"sqlstate", "22p02", "pgx", "postgres", "keycloak", "invalid json"} {
			if strings.Contains(strings.ToLower(body), marker) {
				t.Errorf("control-character displayName response leaks %q: %s", marker, body)
			}
		}
		if got := idp.orgs[org.KeycloakOrgID]; got != beforeKeycloakDisplay {
			t.Errorf("Keycloak display name changed from %q to %q before validation", beforeKeycloakDisplay, got)
		}
		var displayName string
		if err := database.Pool.QueryRow(context.Background(),
			`SELECT display_name FROM organizations WHERE id = $1`, org.ID).Scan(&displayName); err != nil {
			t.Fatal(err)
		}
		if displayName != "Acme" {
			t.Errorf("DB display name = %q, want unchanged Acme", displayName)
		}
		if got := malformedRowCount(t, database, `SELECT count(*) FROM audit_events`); got != beforeAudit {
			t.Errorf("audit rows changed from %d to %d", beforeAudit, got)
		}
		if got := malformedRowCount(t, database, `SELECT count(*) FROM outbox`); got != beforeOutbox {
			t.Errorf("outbox rows changed from %d to %d", beforeOutbox, got)
		}

		status, body = doMalformedTenantRequest(t, server, http.MethodPatch, "/api/v1/tenants/acme",
			`{"displayName":"Acme Café 東京"}`)
		if status != http.StatusOK {
			t.Errorf("valid Unicode displayName status = %d, want 200; body = %s", status, body)
		}
		if got := idp.orgs[org.KeycloakOrgID]; got != "Acme Café 東京" {
			t.Errorf("valid Unicode Keycloak display name = %q", got)
		}

		status, body = doMalformedTenantRequest(t, server, http.MethodPatch, "/api/v1/tenants/acme",
			`{"displayName":"Acme \udb65\udcfd"}`)
		if status != http.StatusOK {
			t.Errorf("supplementary Unicode displayName status = %d, want 200; body = %s", status, body)
		}

		status, body = doMalformedTenantRequest(t, server, http.MethodPatch, "/api/v1/tenants/acme",
			`{"displayName":""}`)
		if status != http.StatusUnprocessableEntity {
			t.Errorf("empty displayName structural status = %d, want 422; body = %s", status, body)
		}
	})
}

func TestBrokeredIssuerURLValidationReturns400(t *testing.T) {
	for _, tc := range []struct {
		name         string
		method       string
		path         string
		body         string
		seedProvider bool
	}{
		{
			name:   "canonical create",
			method: http.MethodPost,
			path:   "/api/v1/tenants/beta/identity/providers",
			body:   `{"alias":"bad","issuerUrl":"0","clientId":"c","clientSecret":"s"}`,
		},
		{
			name:         "canonical update",
			method:       http.MethodPatch,
			path:         "/api/v1/tenants/acme/identity/providers/sso",
			body:         `{"issuerUrl":"https://"}`,
			seedProvider: true,
		},
		{
			name:   "compat create",
			method: http.MethodPut,
			path:   "/api/v1/tenants/beta/identity/provider",
			body:   `{"alias":"bad","issuerUrl":"0","clientId":"c","clientSecret":"s"}`,
		},
		{
			name:         "compat replace",
			method:       http.MethodPut,
			path:         "/api/v1/tenants/acme/identity/provider",
			body:         `{"alias":"sso","issuerUrl":"0","clientId":"c"}`,
			seedProvider: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := setupDB(t)
			bm := newFakeBrokerManager()
			svc := tenancy.NewService(database, newFakeIdP(), tenancy.NewStore(), audit.NewStore()).
				WithIdentityProviderManager(bm)
			acme, _, err := svc.CreateTenant(context.Background(), "user-1", "acme", "Acme")
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := svc.CreateTenant(context.Background(), "user-1", "beta", "Beta"); err != nil {
				t.Fatal(err)
			}
			if tc.seedProvider {
				if _, err := svc.CreateBrokeredIdP(context.Background(), "user-1", "acme", &types.BrokeredIdP{
					Alias: "sso", IssuerURL: "https://idp.example.com", ClientID: "c",
				}, "secret"); err != nil {
					t.Fatal(err)
				}
			}
			server := newMalformedTenantServer(t, svc, []string{"acme", "beta"})

			beforeIDPs := len(bm.idps)
			beforeBrokers := malformedRowCount(t, database, `SELECT count(*) FROM idp_brokers`)
			beforeAudit := malformedRowCount(t, database, `SELECT count(*) FROM audit_events`)
			beforeOutbox := malformedRowCount(t, database, `SELECT count(*) FROM outbox`)
			beforeIssuer := ""
			if spec := bm.idps["org-acme-sso"]; spec != nil {
				beforeIssuer = spec.IssuerURL
			}

			status, body := doMalformedTenantRequest(t, server, tc.method, tc.path, tc.body)
			if status != http.StatusBadRequest {
				t.Errorf("invalid issuer status = %d, want 400; body = %s", status, body)
			}
			if !strings.Contains(body, "issuerUrl must be an absolute HTTPS URL") {
				t.Errorf("invalid issuer detail = %s", body)
			}
			for _, marker := range []string{"tenancy:", "sqlstate", "pgx", "postgres", "keycloak", "invalid port", "parse \"", "unsupported protocol"} {
				if strings.Contains(strings.ToLower(body), marker) {
					t.Errorf("invalid issuer response leaks %q: %s", marker, body)
				}
			}
			if len(bm.idps) != beforeIDPs {
				t.Errorf("Keycloak IdP count changed from %d to %d", beforeIDPs, len(bm.idps))
			}
			if tc.seedProvider {
				if got := bm.idps["org-acme-sso"].IssuerURL; got != beforeIssuer {
					t.Errorf("Keycloak issuer changed from %q to %q", beforeIssuer, got)
				}
				var issuer string
				if err := database.Pool.QueryRow(context.Background(),
					`SELECT issuer_url FROM idp_brokers WHERE org_id = $1 AND alias = 'sso'`, acme.ID).Scan(&issuer); err != nil {
					t.Fatal(err)
				}
				if issuer != beforeIssuer {
					t.Errorf("DB issuer changed from %q to %q", beforeIssuer, issuer)
				}
			}
			if got := malformedRowCount(t, database, `SELECT count(*) FROM idp_brokers`); got != beforeBrokers {
				t.Errorf("IdP broker rows changed from %d to %d", beforeBrokers, got)
			}
			if got := malformedRowCount(t, database, `SELECT count(*) FROM audit_events`); got != beforeAudit {
				t.Errorf("audit rows changed from %d to %d", beforeAudit, got)
			}
			if got := malformedRowCount(t, database, `SELECT count(*) FROM outbox`); got != beforeOutbox {
				t.Errorf("outbox rows changed from %d to %d", beforeOutbox, got)
			}
		})
	}
}
