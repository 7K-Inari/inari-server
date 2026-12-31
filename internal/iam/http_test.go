package iam

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/types"
)

type fakeIAMApplication struct {
	Application
	plan  func(context.Context, Actor, PlanRequest) (Plan, error)
	apply func(context.Context, Actor, Plan, string) (ApplyOutcome, error)
}

func (f *fakeIAMApplication) Plan(ctx context.Context, actor Actor, request PlanRequest) (Plan, error) {
	if f.plan != nil {
		return f.plan(ctx, actor, request)
	}
	return Plan{}, errors.New("unexpected Plan call")
}
func (f *fakeIAMApplication) Apply(ctx context.Context, actor Actor, plan Plan, key string) (ApplyOutcome, error) {
	if f.apply != nil {
		return f.apply(ctx, actor, plan, key)
	}
	return ApplyOutcome{}, errors.New("unexpected Apply call")
}

type fakeIAMTenantResolver struct {
	org *types.Organization
	err error
}

func (f fakeIAMTenantResolver) GetTenant(context.Context, string) (*types.Organization, error) {
	return f.org, f.err
}

type iamStubValidator struct{ id *authn.Identity }

func (v iamStubValidator) Validate(context.Context, string) (*authn.Identity, error) {
	return v.id, nil
}

type iamStubReady struct{}

func (iamStubReady) Ping(context.Context) error { return nil }

func newIAMHTTPTestServer(t *testing.T, application Application, tenants TenantResolver) *httptest.Server {
	t.Helper()
	identity := &authn.Identity{Subject: "user-a", Organizations: []string{"acme"}}
	router, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), iamStubValidator{id: identity}, iamStubReady{})
	NewHandler(application, tenants, errors.New("organization missing")).RegisterRoutes(api)
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	return server
}

func iamHTTPRequest(t *testing.T, method, url string, body any) *http.Response {
	t.Helper()
	var encoded []byte
	var err error
	if body != nil {
		encoded, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	req, err := http.NewRequest(method, url, bytes.NewReader(encoded))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer test")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func TestIAMHTTPPlanApplyPropagatesAuthenticatedContext(t *testing.T) {
	reviewed := Plan{OrgID: "org:org-a", ExpectedPolicySetRevision: 3, PlanHash: "sha256:reviewed"}
	application := &fakeIAMApplication{}
	application.plan = func(_ context.Context, actor Actor, request PlanRequest) (Plan, error) {
		if actor.UserID != "user-a" || actor.Source != "rest" || request.OrgID != "org:org-a" {
			t.Fatalf("Plan actor/request = %+v / %+v", actor, request)
		}
		return reviewed, nil
	}
	application.apply = func(_ context.Context, actor Actor, plan Plan, key string) (ApplyOutcome, error) {
		if actor.UserID != "user-a" || plan.PlanHash != reviewed.PlanHash || key != "http-apply-v1" {
			t.Fatalf("Apply actor/plan/key = %+v / %+v / %q", actor, plan, key)
		}
		return ApplyOutcome{Revision: 4, PlanHash: plan.PlanHash, ProjectionState: ProjectionPending}, nil
	}
	tenants := fakeIAMTenantResolver{org: &types.Organization{ID: "org:org-a", Slug: "acme"}}
	server := newIAMHTTPTestServer(t, application, tenants)

	resp := iamHTTPRequest(t, http.MethodPost, server.URL+"/api/v1/tenants/acme/iam/plan", map[string]any{"orgId": "org:org-a", "bundle": map[string]any{}})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("Plan status = %d: %s", resp.StatusCode, raw)
	}
	var plan Plan
	if err := json.NewDecoder(resp.Body).Decode(&plan); err != nil {
		t.Fatal(err)
	}
	if plan.PlanHash != reviewed.PlanHash {
		t.Fatalf("Plan response = %+v", plan)
	}
	resp = iamHTTPRequest(t, http.MethodPost, server.URL+"/api/v1/tenants/acme/iam/apply", map[string]any{"plan": plan, "idempotencyKey": "http-apply-v1"})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("Apply status = %d: %s", resp.StatusCode, raw)
	}
	var outcome ApplyOutcome
	if err := json.NewDecoder(resp.Body).Decode(&outcome); err != nil {
		t.Fatal(err)
	}
	if outcome.Revision != 4 || outcome.ProjectionState != ProjectionPending {
		t.Fatalf("Apply response = %+v", outcome)
	}
}

func TestIAMOpenAPIOperationParity(t *testing.T) {
	router, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), iamStubValidator{}, iamStubReady{})
	_ = router
	NewHandler(nil, nil).RegisterRoutes(api)
	expected := map[string]string{
		"GET /api/v1/tenants/{org}/iam/policies":                                    "listIAMPolicies",
		"GET /api/v1/tenants/{org}/iam/policies/{name}":                             "getIAMPolicy",
		"GET /api/v1/tenants/{org}/iam/policies/{name}/versions":                    "listIAMPolicyVersions",
		"GET /api/v1/tenants/{org}/iam/policies/{name}/versions/{version}":          "getIAMPolicyVersion",
		"POST /api/v1/tenants/{org}/iam/policies/{name}/clone":                      "cloneIAMPolicy",
		"DELETE /api/v1/tenants/{org}/iam/policies/{name}":                          "deleteIAMPolicy",
		"GET /api/v1/tenants/{org}/iam/roles":                                       "listIAMRoles",
		"GET /api/v1/tenants/{org}/iam/roles/{name}":                                "getIAMRole",
		"GET /api/v1/tenants/{org}/iam/roles/{name}/versions":                       "listIAMRoleVersions",
		"GET /api/v1/tenants/{org}/iam/roles/{name}/versions/{version}":             "getIAMRoleVersion",
		"POST /api/v1/tenants/{org}/iam/roles/{name}/clone":                         "cloneIAMRole",
		"DELETE /api/v1/tenants/{org}/iam/roles/{name}":                             "deleteIAMRole",
		"GET /api/v1/tenants/{org}/iam/role-bindings":                               "listIAMRoleBindings",
		"GET /api/v1/tenants/{org}/iam/role-bindings/{name}":                        "getIAMRoleBinding",
		"GET /api/v1/tenants/{org}/iam/role-bindings/{name}/versions":               "listIAMRoleBindingVersions",
		"GET /api/v1/tenants/{org}/iam/role-bindings/{name}/versions/{version}":     "getIAMRoleBindingVersion",
		"GET /api/v1/tenants/{org}/iam/resource-policies":                           "listIAMResourcePolicies",
		"GET /api/v1/tenants/{org}/iam/resource-policies/{name}":                    "getIAMResourcePolicy",
		"GET /api/v1/tenants/{org}/iam/resource-policies/{name}/versions":           "listIAMResourcePolicyVersions",
		"GET /api/v1/tenants/{org}/iam/resource-policies/{name}/versions/{version}": "getIAMResourcePolicyVersion",
		"DELETE /api/v1/tenants/{org}/iam/resource-policies/{name}":                 "deleteIAMResourcePolicy",
		"POST /api/v1/tenants/{org}/iam/simulate":                                   "simulateIAM",
		"GET /api/v1/tenants/{org}/iam/effective":                                   "effectiveIAM",
		"GET /api/v1/tenants/{org}/iam/reconciliation":                              "getIAMReconciliation",
		"POST /api/v1/tenants/{org}/iam/plan":                                       "planIAM",
		"POST /api/v1/tenants/{org}/iam/apply":                                      "applyIAM",
	}
	actual := make(map[string]string)
	for path, item := range api.OpenAPI().Paths {
		for method, operation := range map[string]*huma.Operation{
			http.MethodGet: item.Get, http.MethodPost: item.Post, http.MethodDelete: item.Delete,
		} {
			if operation != nil {
				actual[method+" "+path] = operation.OperationID
			}
		}
	}
	if len(actual) != len(expected) {
		t.Fatalf("registered IAM operations = %d, want %d: %+v", len(actual), len(expected), actual)
	}
	for route, operationID := range expected {
		if actual[route] != operationID {
			t.Errorf("%s operationId = %q, want %q", route, actual[route], operationID)
		}
	}
}

func TestIAMHTTPAuthenticationAndStrictDocuments(t *testing.T) {
	called := false
	application := &fakeIAMApplication{plan: func(context.Context, Actor, PlanRequest) (Plan, error) {
		called = true
		return Plan{}, nil
	}}
	tenants := fakeIAMTenantResolver{org: &types.Organization{ID: "org:org-a", Slug: "acme"}}
	server := newIAMHTTPTestServer(t, application, tenants)
	req, err := http.NewRequest(http.MethodGet, server.URL+"/api/v1/tenants/acme/iam/policies", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", resp.StatusCode)
	}
	resp = iamHTTPRequest(t, http.MethodGet, server.URL+"/api/v1/tenants/other/iam/policies", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong organization status = %d, want 403", resp.StatusCode)
	}
	for _, body := range []map[string]any{
		{"orgId": "org:org-a", "bundle": map[string]any{}, "unknown": true},
		{"orgId": "org:org-a", "bundle": map[string]any{"policies": []any{map[string]any{
			"orgId": "org:org-a", "name": "conditional", "statements": []any{map[string]any{
				"sid": "Read", "effect": "Allow", "actions": []string{"catalog.items.read"}, "resources": []string{NewWholeTypeIRN("org:org-a", "catalog_item")}, "condition": map[string]any{},
			}},
		}}}},
	} {
		resp = iamHTTPRequest(t, http.MethodPost, server.URL+"/api/v1/tenants/acme/iam/plan", body)
		if resp.StatusCode != http.StatusUnprocessableEntity {
			raw, _ := io.ReadAll(resp.Body)
			t.Errorf("strict Plan body status = %d, want 422: %s", resp.StatusCode, raw)
		}
	}
	if called {
		t.Fatal("strictly invalid Plan reached the application")
	}
}

func TestIAMHTTPErrorMapping(t *testing.T) {
	for _, test := range []struct {
		err  error
		want int
	}{
		{ErrPermissionDenied, http.StatusForbidden},
		{ErrNotFound, http.StatusNotFound},
		{ErrResourceNotFound, http.StatusNotFound},
		{ErrStalePlan, http.StatusConflict},
		{ErrResourceSelectionChanged, http.StatusConflict},
		{ErrSourceGenerationChanged, http.StatusConflict},
		{ErrPublicationChanged, http.StatusConflict},
		{ErrLastEffectiveAdmin, http.StatusConflict},
		{ErrApprovalExpired, http.StatusConflict},
		{ErrApprovalClosed, http.StatusConflict},
		{ErrApprovalRevoked, http.StatusForbidden},
		{&ValidationError{Field: "name", Code: "invalid_name"}, http.StatusUnprocessableEntity},
		{ErrInvalidReference, http.StatusUnprocessableEntity},
	} {
		var status interface{ GetStatus() int }
		mapped := mapIAMError(test.err)
		if !errors.As(mapped, &status) || status.GetStatus() != test.want {
			t.Errorf("mapIAMError(%v) = %#v, want HTTP %d", test.err, mapped, test.want)
		}
	}
}
