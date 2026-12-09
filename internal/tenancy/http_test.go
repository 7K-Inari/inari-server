package tenancy

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/httpserver"
)

func newTenantServerForKeycloakStatus(t *testing.T, status int, responseBody string) *httptest.Server {
	t.Helper()
	keycloak := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/realms/inari/protocol/openid-connect/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":300}`))
		case "/admin/realms/inari/organizations":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(responseBody))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(keycloak.Close)

	svc := NewService(nil, NewKeycloakAdmin(keycloak.URL, "inari", "admin", "secret"), NewStore(), nil)
	router, api := httpserver.NewRouter(
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		stubValidator{id: &authn.Identity{Subject: "u1"}}, stubReady{},
	)
	NewHandler(svc, flagAuthorizer{allow: true}).RegisterRoutes(api)
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	return server
}

func TestCreateTenantDuplicateKeycloakConflictReturns409(t *testing.T) {
	server := newTenantServerForKeycloakStatus(t, http.StatusConflict,
		`{"errorMessage":"A organization with the same name already exists."}`)
	response := testTokenReq(t, http.MethodPost, server.URL+"/api/v1/tenants", `{"slug":"acme","displayName":"Acme"}`)
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate Keycloak organization status = %d, want 409; body = %s", response.StatusCode, body)
	}
	if !strings.Contains(string(body), "tenant slug already exists") {
		t.Errorf("duplicate response does not contain public conflict detail: %s", body)
	}
	if strings.Contains(string(body), "A organization with") || strings.Contains(string(body), "keycloak:") {
		t.Errorf("duplicate response leaks Keycloak internals: %s", body)
	}
}

func TestCreateTenantKeycloakFailureDoesNotBecomeConflict(t *testing.T) {
	server := newTenantServerForKeycloakStatus(t, http.StatusBadGateway,
		`{"errorMessage":"upstream unavailable"}`)
	response := testTokenReq(t, http.MethodPost, server.URL+"/api/v1/tenants", `{"slug":"acme","displayName":"Acme"}`)
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusInternalServerError {
		t.Fatalf("Keycloak upstream failure status = %d, want 500; body = %s", response.StatusCode, body)
	}
	if strings.Contains(string(body), "tenant slug already exists") {
		t.Errorf("upstream failure was mislabeled as a duplicate: %s", body)
	}
}
