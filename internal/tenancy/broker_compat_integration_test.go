//go:build integration

package tenancy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/types"
)

func doProviderCompatRequest(t *testing.T, server *httptest.Server, method, path, body string) (int, []byte) {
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
	return resp.StatusCode, raw
}

func requireProviderCompatObject(t *testing.T, status int, raw []byte, wantAlias string) types.BrokeredIdP {
	t.Helper()
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", status, raw)
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatalf("decode response envelope: %v; body = %s", err, raw)
	}
	rawProvider, ok := envelope["provider"]
	if !ok {
		t.Fatalf("provider is absent from response: %s", raw)
	}
	if trimmed := bytes.TrimSpace(rawProvider); len(trimmed) == 0 || trimmed[0] != '{' {
		t.Fatalf("provider = %s, want a non-null object", rawProvider)
	}
	var provider types.BrokeredIdP
	if err := json.Unmarshal(rawProvider, &provider); err != nil {
		t.Fatalf("decode provider: %v; body = %s", err, raw)
	}
	if provider.Alias != wantAlias {
		t.Fatalf("provider alias = %q, want %q; body = %s", provider.Alias, wantAlias, raw)
	}
	return provider
}

func TestIdentityProviderCompatResponseContract(t *testing.T) {
	database := setupDB(t)
	svc := tenancy.NewService(database, newFakeIdP(), tenancy.NewStore(), audit.NewStore()).
		WithIdentityProviderManager(newFakeBrokerManager())
	if _, _, err := svc.CreateTenant(context.Background(), "user-1", "acme", "Acme"); err != nil {
		t.Fatal(err)
	}

	router, api := httpserver.NewRouter(
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		fixedValidator{id: &authn.Identity{Subject: "user-1", Organizations: []string{"acme"}}}, readyOK{},
	)
	tenancy.NewHandler(svc, allowAdmin{}).RegisterRoutes(api)
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)

	providerPath := "/api/v1/tenants/acme/identity/provider"
	t.Run("unconfigured GET returns an empty envelope", func(t *testing.T) {
		status, raw := doProviderCompatRequest(t, server, http.MethodGet, providerPath, "")
		if status != http.StatusOK {
			t.Fatalf("status = %d, want 200; body = %s", status, raw)
		}
		var envelope map[string]json.RawMessage
		if err := json.Unmarshal(raw, &envelope); err != nil {
			t.Fatalf("decode empty response envelope: %v; body = %s", err, raw)
		}
		if envelope == nil {
			t.Fatalf("unconfigured GET body = %s, want exactly {}", raw)
		}
		if len(envelope) != 0 {
			_, providerPresent := envelope["provider"]
			t.Fatalf("unconfigured GET body = %s, want exactly {}; provider present = %v", raw, providerPresent)
		}
	})

	t.Run("PUT create returns a provider object", func(t *testing.T) {
		status, raw := doProviderCompatRequest(t, server, http.MethodPut, providerPath,
			`{"alias":"sso","issuerUrl":"https://idp.example.com","clientId":"inari-acme","clientSecret":"super-secret","claimMapping":{"email":"mail","groups":"groups"},"domainHints":["acme.com"]}`)
		requireProviderCompatObject(t, status, raw, "sso")
	})

	t.Run("configured GET returns a provider object", func(t *testing.T) {
		status, raw := doProviderCompatRequest(t, server, http.MethodGet, providerPath, "")
		requireProviderCompatObject(t, status, raw, "sso")
	})

	t.Run("PUT replace returns a provider object", func(t *testing.T) {
		status, raw := doProviderCompatRequest(t, server, http.MethodPut, providerPath,
			`{"alias":"sso","issuerUrl":"https://idp.example.com","clientId":"inari-acme-next"}`)
		provider := requireProviderCompatObject(t, status, raw, "sso")
		if provider.ClientID != "inari-acme-next" {
			t.Fatalf("provider clientId = %q, want inari-acme-next", provider.ClientID)
		}
	})

	t.Run("domain PUT returns a provider object", func(t *testing.T) {
		status, raw := doProviderCompatRequest(t, server, http.MethodPut, providerPath+"/domains",
			`{"domainHints":["login.example.com"]}`)
		provider := requireProviderCompatObject(t, status, raw, "sso")
		if len(provider.DomainHints) != 1 || provider.DomainHints[0] != "login.example.com" {
			t.Fatalf("provider domainHints = %v, want [login.example.com]", provider.DomainHints)
		}
	})
}
