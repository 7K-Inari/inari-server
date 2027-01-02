package adoption

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/types"
)

type routeIdentityValidator struct {
	identity *authn.Identity
	err      error
}

func (v routeIdentityValidator) Validate(context.Context, string) (*authn.Identity, error) {
	return v.identity, v.err
}

type routeSemantic struct {
	allowed map[string]bool
	actions []string
}

func (s *routeSemantic) Check(_ context.Context, request authz.CheckRequest) (bool, error) {
	action := string(request.Action)
	s.actions = append(s.actions, action)
	return s.allowed[action], nil
}

func (s *routeSemantic) BatchCheck(context.Context, authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
	return nil, nil
}

type routeAdoptionApplication struct {
	snapshotCalls int
	listCalls     int
	doraCalls     int
	loginCalls    int
}

func (a *routeAdoptionApplication) Snapshot(context.Context, string, string, Window) (AdoptionView, error) {
	a.snapshotCalls++
	return AdoptionView{Meta: ViewMeta{RefreshStatus: "fresh"}}, nil
}

func (a *routeAdoptionApplication) ListOrganizationSnapshots(context.Context, Window, string, int) ([]OrganizationAdoptionView, string, error) {
	a.listCalls++
	return []OrganizationAdoptionView{}, "", nil
}

func (a *routeAdoptionApplication) DORA(context.Context, string, string, string) (DORAView, error) {
	a.doraCalls++
	return DORAView{Status: "unknown", Reason: "no_reviewed_result"}, nil
}

func (a *routeAdoptionApplication) RecordLogin(context.Context, LoginEvent) (bool, error) {
	a.loginCalls++
	return false, nil
}

type routeAuthFixture struct {
	router   http.Handler
	tenants  *authorizationTenantResolver
	semantic *routeSemantic
	app      *routeAdoptionApplication
}

func newRouteAuthFixture(identity *authn.Identity, identityErr error, allowed map[string]bool, platformAllowed bool) *routeAuthFixture {
	router, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), routeIdentityValidator{identity: identity, err: identityErr}, nil)
	tenants := &authorizationTenantResolver{org: &types.Organization{ID: "org:a", Slug: "a", DisplayName: "secret-org"}}
	semantic := &routeSemantic{allowed: allowed}
	auth := Authorization{Tenants: tenants, Semantic: semantic, Platform: authorizationPlatform{allowed: platformAllowed}}
	app := &routeAdoptionApplication{}
	NewHandler(app, app, auth).RegisterRoutes(api)
	return &routeAuthFixture{router: router, tenants: tenants, semantic: semantic, app: app}
}

func (f *routeAuthFixture) calls() int {
	return f.app.snapshotCalls + f.app.listCalls + f.app.doraCalls + f.app.loginCalls
}

func (f *routeAuthFixture) request(t *testing.T, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer offline-auth-double")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, req)
	return response
}

func assertRouteResponsePrivacy(t *testing.T, response *httptest.ResponseRecorder, orgSecret string) {
	t.Helper()
	if strings.Contains(response.Body.String(), orgSecret) || strings.Contains(response.Body.String(), "org:a") {
		t.Fatalf("response disclosed organization identity: %s", response.Body.String())
	}
	var document any
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatalf("decode response for privacy check: %v", err)
	}
	if err := rejectRoutePrivateJSON(document); err != nil {
		t.Fatal(err)
	}
}

func rejectRoutePrivateJSON(value any) error {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			normalized := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(key, "_", ""), "-", ""))
			switch normalized {
			case "actor", "actorsubject", "userid", "useremail", "email", "activitytimeline", "usertimeline", "auditpayload", "actorclass":
				return fmt.Errorf("private response field %q", key)
			}
			if err := rejectRoutePrivateJSON(child); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range typed {
			if err := rejectRoutePrivateJSON(child); err != nil {
				return err
			}
		}
	}
	return nil
}

func TestRouteAdoptionApplicationCallCountersDetectEveryMethod(t *testing.T) {
	app := &routeAdoptionApplication{}
	if _, err := app.Snapshot(context.Background(), ScopeOrganization, "org:a", Window24h); err != nil {
		t.Fatal(err)
	}
	if _, _, err := app.ListOrganizationSnapshots(context.Background(), Window24h, "", 100); err != nil {
		t.Fatal(err)
	}
	if _, err := app.DORA(context.Background(), ScopeOrganization, "org:a", "2027-01"); err != nil {
		t.Fatal(err)
	}
	if _, err := app.RecordLogin(context.Background(), LoginEvent{}); err != nil {
		t.Fatal(err)
	}
	if app.snapshotCalls != 1 || app.listCalls != 1 || app.doraCalls != 1 || app.loginCalls != 1 {
		t.Fatalf("application call counters = snapshot %d, list %d, DORA %d, login %d; want one each", app.snapshotCalls, app.listCalls, app.doraCalls, app.loginCalls)
	}
}

func TestAdoptionAndLoginRealHumaAuthorizationMatrix(t *testing.T) {
	routes := []struct {
		name   string
		method string
		path   string
		body   string
		action string
	}{
		{name: "organization adoption", method: http.MethodGet, path: "/api/v1/tenants/a/adoption?window=24h", action: "analytics.read"},
		{name: "organization DORA", method: http.MethodGet, path: "/api/v1/tenants/a/adoption/dora?month=2027-01", action: "analytics.read"},
		{name: "login", method: http.MethodPost, path: "/api/v1/tenants/a/adoption/activity-events/login", body: `{"version":"v1","eventId":"` + loginEventID + `"}`, action: "organization.read"},
	}
	for _, route := range routes {
		t.Run(route.name, func(t *testing.T) {
			t.Run("unauthenticated", func(t *testing.T) {
				fixture := newRouteAuthFixture(nil, errors.New("invalid token"), nil, false)
				response := fixture.request(t, route.method, route.path, route.body)
				if response.Code != http.StatusUnauthorized {
					t.Fatalf("status = %d, want 401: %s", response.Code, response.Body.String())
				}
				if fixture.calls() != 0 {
					t.Fatal("unauthenticated request reached the application")
				}
			})
			t.Run("nonmember cannot switch organizations or learn tenant", func(t *testing.T) {
				identity := &authn.Identity{Subject: "cross-org", Organizations: []string{"other"}, ActorClass: types.ActorClassHuman}
				fixture := newRouteAuthFixture(identity, nil, map[string]bool{route.action: true}, false)
				response := fixture.request(t, route.method, route.path, route.body)
				if response.Code != http.StatusForbidden {
					t.Fatalf("status = %d, want 403: %s", response.Code, response.Body.String())
				}
				if fixture.tenants.lookups != 0 {
					t.Fatal("nonmember caused a tenant lookup")
				}
				assertRouteResponsePrivacy(t, response, "secret-org")
				if fixture.calls() != 0 {
					t.Fatal("cross-org request reached the application")
				}
			})
			t.Run("wrong permission is denied with exact action", func(t *testing.T) {
				identity := &authn.Identity{Subject: "member-wrong", Organizations: []string{"a"}, ActorClass: types.ActorClassHuman}
				allowed := map[string]bool{"analytics.read": true, "analytics.rice.draft": true, "analytics.rice.finalize": true, "organization.read": true}
				delete(allowed, route.action)
				fixture := newRouteAuthFixture(identity, nil, allowed, false)
				response := fixture.request(t, route.method, route.path, route.body)
				if response.Code != http.StatusForbidden {
					t.Fatalf("status = %d, want 403: %s", response.Code, response.Body.String())
				}
				if len(fixture.semantic.actions) != 1 || fixture.semantic.actions[0] != route.action {
					t.Fatalf("checked actions = %v, want only %s", fixture.semantic.actions, route.action)
				}
				assertRouteResponsePrivacy(t, response, "secret-org")
				if fixture.calls() != 0 {
					t.Fatal("denied request reached the application")
				}
			})
			t.Run("exact permission succeeds", func(t *testing.T) {
				identity := &authn.Identity{Subject: "member-exact", Organizations: []string{"a"}, ActorClass: types.ActorClassHuman}
				fixture := newRouteAuthFixture(identity, nil, map[string]bool{route.action: true}, false)
				response := fixture.request(t, route.method, route.path, route.body)
				if response.Code != http.StatusOK {
					t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
				}
				if len(fixture.semantic.actions) != 1 || fixture.semantic.actions[0] != route.action {
					t.Fatalf("checked actions = %v, want only %s", fixture.semantic.actions, route.action)
				}
				assertRouteResponsePrivacy(t, response, "secret-org")
			})
			t.Run("Inari admin override succeeds without org membership", func(t *testing.T) {
				identity := &authn.Identity{Subject: "inari-admin", ActorClass: types.ActorClassHuman}
				fixture := newRouteAuthFixture(identity, nil, nil, true)
				response := fixture.request(t, route.method, route.path, route.body)
				if response.Code != http.StatusOK {
					t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
				}
				assertRouteResponsePrivacy(t, response, "secret-org")
			})
		})
	}
}

func TestAdoptionPlatformRealHumaRequiresAdmin(t *testing.T) {
	routes := []struct {
		name   string
		method string
		path   string
	}{
		{name: "instance adoption", method: http.MethodGet, path: "/api/v1/platform/adoption?window=24h"},
		{name: "organization list", method: http.MethodGet, path: "/api/v1/platform/adoption/organizations?window=24h&limit=100"},
		{name: "instance DORA", method: http.MethodGet, path: "/api/v1/platform/adoption/dora?month=2027-01"},
	}
	for _, route := range routes {
		t.Run(route.name, func(t *testing.T) {
			t.Run("unauthenticated", func(t *testing.T) {
				fixture := newRouteAuthFixture(nil, errors.New("invalid token"), nil, false)
				if response := fixture.request(t, route.method, route.path, ""); response.Code != http.StatusUnauthorized {
					t.Fatalf("status = %d, want 401", response.Code)
				}
				if fixture.calls() != 0 {
					t.Fatal("unauthenticated platform request reached the application")
				}
			})
			t.Run("all org permissions are not platform admin", func(t *testing.T) {
				identity := &authn.Identity{Subject: "org-operator", Organizations: []string{"a"}, ActorClass: types.ActorClassHuman}
				fixture := newRouteAuthFixture(identity, nil, map[string]bool{"analytics.read": true, "analytics.rice.draft": true, "analytics.rice.finalize": true, "organization.read": true}, false)
				response := fixture.request(t, route.method, route.path, "")
				if response.Code != http.StatusForbidden {
					t.Fatalf("status = %d, want 403: %s", response.Code, response.Body.String())
				}
				assertRouteResponsePrivacy(t, response, "secret-org")
				if fixture.calls() != 0 {
					t.Fatal("non-admin platform request reached the application")
				}
			})
			t.Run("platform admin succeeds", func(t *testing.T) {
				identity := &authn.Identity{Subject: "inari-admin", ActorClass: types.ActorClassHuman}
				fixture := newRouteAuthFixture(identity, nil, nil, true)
				response := fixture.request(t, route.method, route.path, "")
				if response.Code != http.StatusOK {
					t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
				}
				assertRouteResponsePrivacy(t, response, "secret-org")
			})
		})
	}
}
