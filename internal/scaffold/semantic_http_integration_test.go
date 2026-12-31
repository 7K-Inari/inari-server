//go:build integration

package scaffold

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
	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/capabilities"
	"github.com/7K-Inari/inari-server/internal/catalog"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/7K-Inari/inari-server/internal/types"
)

type semanticScaffoldHTTPValidator struct{}

func (semanticScaffoldHTTPValidator) Validate(_ context.Context, token string) (*authn.Identity, error) {
	switch token {
	case "member":
		return &authn.Identity{Subject: "user-a", Organizations: []string{"a"}}, nil
	case "outsider":
		return &authn.Identity{Subject: "user-b", Organizations: []string{"b"}}, nil
	default:
		return nil, errors.New("invalid token")
	}
}

type semanticScaffoldHTTPTenants map[string]*types.Organization

func (t semanticScaffoldHTTPTenants) GetTenant(_ context.Context, slug string) (*types.Organization, error) {
	if org := t[slug]; org != nil {
		return org, nil
	}
	return nil, tenancy.ErrOrgNotFound
}

func TestSemanticScaffoldHTTPMembershipTemplateAndRunLifecycle(t *testing.T) {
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
		('template/global','template','one',TRUE),('template/other','template','two',TRUE);
		INSERT INTO catalog_item_versions(item_id,version,payload) VALUES
		('template/global','1.0.0','{}'),('template/other','1.0.0','{}')`); err != nil {
		t.Fatal(err)
	}
	allowed := map[authz.Action]bool{
		"organization.read": true, "templates.templates.read": true, "templates.runs.create": true,
		"templates.runs.read": true, "templates.runs.cancel": true, "templates.runs.retry": true,
	}
	authorizer := &scaffoldSemanticAuthorizer{}
	authorizer.check = func(request authz.CheckRequest) (bool, error) { return allowed[request.Action], nil }
	authorizer.batch = func(request authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
		decisions := make([]authz.BatchCheckDecision, len(request.Candidates))
		for i, candidate := range request.Candidates {
			decisions[i] = authz.BatchCheckDecision{Resource: candidate, Allowed: allowed[request.Action]}
		}
		return decisions, nil
	}
	publication := &scaffoldPublicationChecker{published: func(_, _ authz.ResourceRef) (bool, error) { return true, nil }}
	legacyCatalog := catalog.NewService(database, catalog.NewStore(), nil, audit.NewStore(), nil)
	semanticCatalog, err := catalog.NewSemanticService(legacyCatalog, capabilities.NewStore(), authorizer, publication)
	if err != nil {
		t.Fatal(err)
	}
	base := NewService(database, NewStore(), audit.NewStore(), legacyCatalog, Config{}, nil)
	service, err := NewSemanticService(base, semanticCatalog, authorizer)
	if err != nil {
		t.Fatal(err)
	}
	router, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), semanticScaffoldHTTPValidator{}, database)
	NewSemanticHandler(service, semanticScaffoldHTTPTenants{"a": {ID: "org:a", Slug: "a"}}).RegisterRoutes(api)
	server := httptest.NewServer(router)
	defer server.Close()
	request := func(method, path, token, body string) (int, []byte) {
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
		return resp.StatusCode, raw
	}

	code, body := request(http.MethodGet, "/api/v1/tenants/a/templates?limit=1", "member", "")
	if code != http.StatusOK || !strings.Contains(string(body), `"nextOffset":1`) || strings.Contains(string(body), `"total"`) {
		t.Fatalf("bounded templates response = %d %s", code, body)
	}
	if code, _ := request(http.MethodGet, "/api/v1/tenants/a/templates?limit=1", "outsider", ""); code != http.StatusForbidden {
		t.Fatalf("outsider status = %d, want 403", code)
	}
	allowed["organization.read"] = false
	if code, _ := request(http.MethodGet, "/api/v1/tenants/a/templates?limit=1", "member", ""); code != http.StatusForbidden {
		t.Fatalf("organization semantic denial = %d, want 403", code)
	}
	allowed["organization.read"] = true
	if code, _ := request(http.MethodGet, "/api/v1/tenants/a/scaffolds", "member", ""); code != http.StatusNotFound {
		t.Fatalf("legacy scaffold alias status = %d, want 404", code)
	}

	code, body = request(http.MethodPost, "/api/v1/tenants/a/templates/template/global/runs", "member", `{"values":{}}`)
	if code != http.StatusCreated {
		t.Fatalf("create run = %d %s, want 201", code, body)
	}
	var created struct {
		Run struct {
			ID string `json:"id"`
		} `json:"run"`
	}
	if err := json.Unmarshal(body, &created); err != nil || created.Run.ID == "" {
		t.Fatalf("create response = %s, %v", body, err)
	}
	code, body = request(http.MethodGet, "/api/v1/tenants/a/scaffold-runs/"+created.Run.ID, "member", "")
	if code != http.StatusOK || !strings.Contains(string(body), created.Run.ID) {
		t.Fatalf("get run = %d %s", code, body)
	}
	allowed["templates.runs.cancel"] = false
	code, _ = request(http.MethodPost, "/api/v1/tenants/a/scaffold-runs/"+created.Run.ID+"/cancel", "member", "")
	if code != http.StatusNotFound {
		t.Fatalf("denied cancel = %d, want not-found privacy", code)
	}
	var cancelled bool
	if err := database.Pool.QueryRow(ctx, `SELECT cancelled_at IS NOT NULL FROM scaffold_runs WHERE id=$1`, created.Run.ID).Scan(&cancelled); err != nil || cancelled {
		t.Fatalf("denied HTTP cancel mutated run = %t, %v", cancelled, err)
	}
}
