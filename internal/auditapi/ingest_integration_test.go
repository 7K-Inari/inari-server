//go:build integration

package auditapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/auditapi"
	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/7K-Inari/inari-server/internal/types"
)

type integrationValidator map[string]*authn.Identity

func (v integrationValidator) Validate(_ context.Context, token string) (*authn.Identity, error) {
	if identity := v[token]; identity != nil {
		return identity, nil
	}
	return nil, errors.New("invalid token")
}

type integrationTenants map[string]*types.Organization

func (t integrationTenants) GetTenant(_ context.Context, slug string) (*types.Organization, error) {
	if org := t[slug]; org != nil {
		return org, nil
	}
	return nil, tenancy.ErrOrgNotFound
}

type integrationAuthorizer struct{}

func (integrationAuthorizer) Check(_ context.Context, user, relation, object string) (bool, error) {
	return relation == authz.RelationTenantRead && object == authz.OrgObject("org:1") && user == authz.UserObject("user-reader"), nil
}

func (integrationAuthorizer) ListObjects(context.Context, string, string, string) ([]string, error) {
	return nil, nil
}

type auditResponse struct {
	Event  types.AuditEvent `json:"event"`
	Replay bool             `json:"replay"`
}

func setupAuditServer(t *testing.T) (*httptest.Server, *db.DB) {
	t.Helper()
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations
		(id, slug, display_name, keycloak_org_id) VALUES ('org:1','acme','Acme','kc-1')`); err != nil {
		t.Fatal(err)
	}
	validator := integrationValidator{
		"service":       {Subject: "service-1", AuthorizedParty: "audit-writer", Scopes: []string{"audit"}},
		"wrong-scope":   {Subject: "service-1", AuthorizedParty: "audit-writer"},
		"wrong-subject": {Subject: "user-1", AuthorizedParty: "audit-writer", Scopes: []string{"audit"}},
		"wrong-client":  {Subject: "service-1", AuthorizedParty: "other-client", Scopes: []string{"audit"}},
		"reader":        {Subject: "user-reader", Organizations: []string{"acme"}},
	}
	router, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), validator, database)
	auditapi.NewHandler(database, audit.NewStore(), integrationTenants{
		"acme": {ID: "org:1", Slug: "acme", DisplayName: "Acme"},
	}, integrationAuthorizer{}).WithAuditServiceIdentities(map[string]string{
		"audit-writer": "service-1",
	}).RegisterRoutes(api)
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	return server, database
}

func auditRequest(t *testing.T, server *httptest.Server, method, path, token, body string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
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

func TestAuditIngestionAppendReplayAndMachineRead(t *testing.T) {
	server, database := setupAuditServer(t)
	body := `{"eventId":"event-1","actor":"user-admin","action":"support.example","objectType":"tenant","objectId":"org:1","payload":{"value":true,"reason":"verification"}}`

	status, raw := auditRequest(t, server, http.MethodPost, "/api/v1/tenants/acme/audit-events", "service", body)
	if status != http.StatusOK {
		t.Fatalf("append status = %d, body = %s", status, raw)
	}
	var appended auditResponse
	if err := json.Unmarshal(raw, &appended); err != nil {
		t.Fatal(err)
	}
	if appended.Replay || appended.Event.ID == "" || appended.Event.OrgID != "org:1" ||
		appended.Event.Actor != "user-admin" || appended.Event.Impersonator != "audit-writer:service-1" ||
		appended.Event.CreatedAt.IsZero() {
		t.Fatalf("unexpected appended event: %+v", appended)
	}

	status, raw = auditRequest(t, server, http.MethodPost, "/api/v1/tenants/acme/audit-events", "service", body)
	if status != http.StatusOK {
		t.Fatalf("replay status = %d, body = %s", status, raw)
	}
	var replayed auditResponse
	if err := json.Unmarshal(raw, &replayed); err != nil {
		t.Fatal(err)
	}
	if !replayed.Replay || replayed.Event.ID != appended.Event.ID {
		t.Fatalf("replay did not return original event: %+v", replayed)
	}

	changed := strings.Replace(body, `"verification"`, `"changed"`, 1)
	status, _ = auditRequest(t, server, http.MethodPost, "/api/v1/tenants/acme/audit-events", "service", changed)
	if status != http.StatusConflict {
		t.Fatalf("substitution status = %d, want 409", status)
	}
	status, raw = auditRequest(t, server, http.MethodGet, "/api/v1/tenants/acme/audit-events?limit=10", "service", "")
	if status != http.StatusOK {
		t.Fatalf("machine read status = %d, body = %s", status, raw)
	}
	var listed struct {
		Events []types.AuditEvent `json:"events"`
	}
	if err := json.Unmarshal(raw, &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Events) != 1 || listed.Events[0].ID != appended.Event.ID {
		t.Fatalf("machine audit read = %+v", listed.Events)
	}
	status, _ = auditRequest(t, server, http.MethodGet, "/api/v1/tenants/acme/audit-events?limit=10", "reader", "")
	if status != http.StatusOK {
		t.Fatalf("interactive read status = %d, want 200", status)
	}

	var count int
	if err := database.Pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_events WHERE org_id='org:1'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("stored audit events = %d, want 1", count)
	}
}

func TestAuditIngestionIdentityAndTenantValidation(t *testing.T) {
	server, _ := setupAuditServer(t)
	body := `{"eventId":"event-2","actor":"user-admin","action":"support.example","objectType":"tenant","objectId":"org:1","payload":{}}`
	for _, token := range []string{"wrong-scope", "wrong-subject", "wrong-client"} {
		status, _ := auditRequest(t, server, http.MethodPost, "/api/v1/tenants/acme/audit-events", token, body)
		if status != http.StatusForbidden {
			t.Fatalf("token %q status = %d, want 403", token, status)
		}
	}
	status, _ := auditRequest(t, server, http.MethodPost, "/api/v1/tenants/acme/audit-events", "", body)
	if status != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", status)
	}
	status, _ = auditRequest(t, server, http.MethodPost, "/api/v1/tenants/unknown/audit-events", "service", body)
	if status != http.StatusNotFound {
		t.Fatalf("unknown tenant status = %d, want 404", status)
	}
}
