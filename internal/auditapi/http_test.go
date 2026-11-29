package auditapi_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/auditapi"
	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/httpserver"
)

type stubValidator struct{ identity *authn.Identity }

func (v stubValidator) Validate(context.Context, string) (*authn.Identity, error) {
	return v.identity, nil
}

func TestAuditIngestionRejectsUnconfiguredService(t *testing.T) {
	identity := &authn.Identity{
		Subject: "service-1", AuthorizedParty: "audit-writer", Scopes: []string{"audit"},
	}
	router, api := httpserver.NewRouter(
		slog.New(slog.NewTextHandler(io.Discard, nil)), stubValidator{identity: identity}, nil,
	)
	auditapi.NewHandler(nil, audit.NewStore(), nil, nil).RegisterRoutes(api)
	server := httptest.NewServer(router)
	defer server.Close()

	req, err := http.NewRequest(http.MethodPost, server.URL+"/api/v1/tenants/acme/audit-events", strings.NewReader(`{
		"eventId":"event-1","actor":"user-1","action":"support.example",
		"objectType":"tenant","objectId":"org:1","payload":{"value":true}
	}`))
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
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unconfigured audit service status = %d, want 403", resp.StatusCode)
	}
}
