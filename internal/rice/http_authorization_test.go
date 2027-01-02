package rice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/7K-Inari/inari-server/internal/adoption"
	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	serverTypes "github.com/7K-Inari/inari-server/internal/types"
)

type riceRouteValidator struct {
	identity *authn.Identity
	err      error
}

func (v riceRouteValidator) Validate(context.Context, string) (*authn.Identity, error) {
	return v.identity, v.err
}

type riceRouteTenantResolver struct {
	org     *serverTypes.Organization
	lookups int
}

func (r *riceRouteTenantResolver) GetTenant(context.Context, string) (*serverTypes.Organization, error) {
	r.lookups++
	return r.org, nil
}

type riceRouteSemantic struct {
	allowed map[string]bool
	actions []string
}

func (s *riceRouteSemantic) Check(_ context.Context, request authz.CheckRequest) (bool, error) {
	action := string(request.Action)
	s.actions = append(s.actions, action)
	return s.allowed[action], nil
}

func (s *riceRouteSemantic) BatchCheck(context.Context, authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
	return nil, nil
}

type riceRoutePlatform struct{ allowed bool }

func (p riceRoutePlatform) Check(_ context.Context, _, relation, object string) (bool, error) {
	return p.allowed && relation == authz.RelationOrgCreator && object == authz.ObjectPlatform, nil
}

func (p riceRoutePlatform) ListObjects(context.Context, string, string, string) ([]string, error) {
	return nil, nil
}

type riceAuthFixture struct {
	router   http.Handler
	tenants  *riceRouteTenantResolver
	semantic *riceRouteSemantic
	store    *routeHTTPStore
}

func newRiceAuthFixture(identity *authn.Identity, identityErr error, allowed map[string]bool, platformAllowed bool) *riceAuthFixture {
	router, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), riceRouteValidator{identity: identity, err: identityErr}, nil)
	tenants := &riceRouteTenantResolver{org: &serverTypes.Organization{ID: "org:a", Slug: "a", DisplayName: "secret-org"}}
	semantic := &riceRouteSemantic{allowed: allowed}
	auth := adoption.Authorization{Tenants: tenants, Semantic: semantic, Platform: riceRoutePlatform{allowed: platformAllowed}}
	proposalID := uuid.MustParse("018fc940-4b62-4f2f-8f6f-8a2a4f82a0f1")
	proposal := Proposal{ID: proposalID, OwnerScope: "organization", OrgID: "org:a", Title: "Valid", Description: "body",
		Status: "draft", CurrentRevision: 1, CreatedAt: time.Date(2027, time.January, 1, 0, 0, 0, 0, time.UTC),
		Head: Revision{Revision: 1, Title: "Valid", Description: "body", Status: "draft"}}
	store := &routeHTTPStore{fakeHTTPStore{proposal: proposal, ownerScope: "organization", ownerOrgID: "org:a",
		listItems: []Proposal{proposal}, revisionItems: []Revision{{Revision: 1, Title: "Valid"}}}}
	(&Handler{store: store, auth: auth}).RegisterRoutes(api)
	return &riceAuthFixture{router: router, tenants: tenants, semantic: semantic, store: store}
}

func (f *riceAuthFixture) request(t *testing.T, method, path, body string) *httptest.ResponseRecorder {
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

func assertRiceResponsePrivacy(t *testing.T, response *httptest.ResponseRecorder) {
	t.Helper()
	if response.Code >= 400 && (strings.Contains(response.Body.String(), "secret-org") || strings.Contains(response.Body.String(), "org:a")) {
		t.Fatalf("error response disclosed organization identity: %s", response.Body.String())
	}
	var document any
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatalf("decode response for privacy check: %v", err)
	}
	if err := rejectRicePrivateJSON(document); err != nil {
		t.Fatal(err)
	}
}

func rejectRicePrivateJSON(value any) error {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			normalized := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(key, "_", ""), "-", ""))
			switch normalized {
			case "actor", "actorsubject", "userid", "useremail", "email", "activitytimeline", "usertimeline", "auditpayload", "actorclass":
				return fmt.Errorf("private response field %q", key)
			}
			if err := rejectRicePrivateJSON(child); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range typed {
			if err := rejectRicePrivateJSON(child); err != nil {
				return err
			}
		}
	}
	return nil
}

func TestRouteHTTPStoreCallCountersDetectEveryMethod(t *testing.T) {
	fixture := newRiceAuthFixture(&authn.Identity{Subject: "counter"}, nil, nil, false)
	store := fixture.store
	ctx := context.Background()
	id := uuid.MustParse("018fc940-4b62-4f2f-8f6f-8a2a4f82a0f1")
	_, _ = store.Create(ctx, CreateInput{})
	_, _ = store.Get(ctx, "organization", "org:a", id)
	_, _, _ = store.ListPage(ctx, "organization", "org:a", "", "", 100)
	_, _, _ = store.ProposalOwner(ctx, id)
	_, _ = store.UpdateDraft(ctx, "organization", "org:a", id, 1, "title", "description", "actor")
	_, _ = store.RefreshReach(ctx, "organization", "org:a", id, 1, "active_users", adoption.Window24h, "actor")
	_, _ = store.UpdateScores(ctx, "organization", "org:a", id, 1, 2, 80, 4, "actor")
	_, _ = store.Finalize(ctx, "organization", "org:a", id, 1, "actor")
	_, _, _ = store.RevisionsPage(ctx, "organization", "org:a", id, 0, 100)
	want := []string{"create", "get", "list", "owner", "updateDraft", "refreshReach", "updateScores", "finalize", "revisions"}
	if !slices.Equal(store.calls, want) {
		t.Fatalf("recorded calls = %v, want %v", store.calls, want)
	}
}

func TestRiceOrganizationRealHumaAuthorizationMatrix(t *testing.T) {
	proposalID := "018fc940-4b62-4f2f-8f6f-8a2a4f82a0f1"
	routes := []struct {
		name       string
		method     string
		path       string
		body       string
		action     string
		wantStatus int
	}{
		{name: "create", method: http.MethodPost, path: "/api/v1/tenants/a/rice-proposals", body: `{"title":"Valid","description":"body","population":"active_users","window":"24h"}`, action: "analytics.rice.draft", wantStatus: http.StatusCreated},
		{name: "list", method: http.MethodGet, path: "/api/v1/tenants/a/rice-proposals?limit=100", action: "analytics.read", wantStatus: http.StatusOK},
		{name: "get", method: http.MethodGet, path: "/api/v1/tenants/a/rice-proposals/" + proposalID, action: "analytics.read", wantStatus: http.StatusOK},
		{name: "patch", method: http.MethodPatch, path: "/api/v1/tenants/a/rice-proposals/" + proposalID, body: `{"title":"Valid","description":"body","expectedRevision":1}`, action: "analytics.rice.draft", wantStatus: http.StatusOK},
		{name: "reach", method: http.MethodPut, path: "/api/v1/tenants/a/rice-proposals/" + proposalID + "/reach", body: `{"population":"active_users","window":"24h","expectedRevision":1}`, action: "analytics.rice.draft", wantStatus: http.StatusOK},
		{name: "scores", method: http.MethodPut, path: "/api/v1/tenants/a/rice-proposals/" + proposalID + "/scores", body: `{"impact":2,"confidence":80,"effort":4,"expectedRevision":1}`, action: "analytics.rice.finalize", wantStatus: http.StatusOK},
		{name: "finalize", method: http.MethodPost, path: "/api/v1/tenants/a/rice-proposals/" + proposalID + "/finalize", body: `{"expectedRevision":1}`, action: "analytics.rice.finalize", wantStatus: http.StatusOK},
		{name: "revisions", method: http.MethodGet, path: "/api/v1/tenants/a/rice-proposals/" + proposalID + "/revisions?limit=100", action: "analytics.read", wantStatus: http.StatusOK},
	}
	for _, route := range routes {
		t.Run(route.name, func(t *testing.T) {
			t.Run("unauthenticated", func(t *testing.T) {
				fixture := newRiceAuthFixture(nil, errors.New("invalid token"), nil, false)
				response := fixture.request(t, route.method, route.path, route.body)
				if response.Code != http.StatusUnauthorized {
					t.Fatalf("status = %d, want 401: %s", response.Code, response.Body.String())
				}
				if len(fixture.store.calls) != 0 {
					t.Fatal("unauthenticated request reached the store")
				}
			})
			t.Run("nonmember cannot switch organizations or learn tenant", func(t *testing.T) {
				identity := &authn.Identity{Subject: "cross-org", Organizations: []string{"other"}, ActorClass: serverTypes.ActorClassHuman}
				fixture := newRiceAuthFixture(identity, nil, map[string]bool{route.action: true}, false)
				response := fixture.request(t, route.method, route.path, route.body)
				if response.Code != http.StatusForbidden {
					t.Fatalf("status = %d, want 403: %s", response.Code, response.Body.String())
				}
				if fixture.tenants.lookups != 0 {
					t.Fatal("nonmember caused a tenant lookup")
				}
				assertRiceResponsePrivacy(t, response)
				if len(fixture.store.calls) != 0 {
					t.Fatal("cross-org request reached the store")
				}
			})
			t.Run("wrong permission is denied with exact action", func(t *testing.T) {
				identity := &authn.Identity{Subject: "member-wrong", Organizations: []string{"a"}, ActorClass: serverTypes.ActorClassHuman}
				allowed := map[string]bool{"analytics.read": true, "analytics.rice.draft": true, "analytics.rice.finalize": true}
				delete(allowed, route.action)
				fixture := newRiceAuthFixture(identity, nil, allowed, false)
				response := fixture.request(t, route.method, route.path, route.body)
				if response.Code != http.StatusForbidden {
					t.Fatalf("status = %d, want 403: %s", response.Code, response.Body.String())
				}
				if len(fixture.semantic.actions) != 1 || fixture.semantic.actions[0] != route.action {
					t.Fatalf("checked actions = %v, want only %s", fixture.semantic.actions, route.action)
				}
				assertRiceResponsePrivacy(t, response)
				if len(fixture.store.calls) != 0 {
					t.Fatal("denied request reached the store")
				}
			})
			t.Run("exact permission succeeds", func(t *testing.T) {
				identity := &authn.Identity{Subject: "member-exact", Organizations: []string{"a"}, ActorClass: serverTypes.ActorClassHuman}
				fixture := newRiceAuthFixture(identity, nil, map[string]bool{route.action: true}, false)
				response := fixture.request(t, route.method, route.path, route.body)
				if response.Code != route.wantStatus {
					t.Fatalf("status = %d, want %d: %s", response.Code, route.wantStatus, response.Body.String())
				}
				if len(fixture.semantic.actions) != 1 || fixture.semantic.actions[0] != route.action {
					t.Fatalf("checked actions = %v, want only %s", fixture.semantic.actions, route.action)
				}
				assertRiceResponsePrivacy(t, response)
			})
			t.Run("Inari admin override succeeds without org membership", func(t *testing.T) {
				identity := &authn.Identity{Subject: "inari-admin", ActorClass: serverTypes.ActorClassHuman}
				fixture := newRiceAuthFixture(identity, nil, nil, true)
				response := fixture.request(t, route.method, route.path, route.body)
				if response.Code != route.wantStatus {
					t.Fatalf("status = %d, want %d: %s", response.Code, route.wantStatus, response.Body.String())
				}
				assertRiceResponsePrivacy(t, response)
			})
		})
	}
}

func TestRicePlatformRealHumaRequiresAdmin(t *testing.T) {
	proposalID := "018fc940-4b62-4f2f-8f6f-8a2a4f82a0f1"
	routes := []struct {
		name       string
		method     string
		path       string
		body       string
		wantStatus int
	}{
		{name: "create", method: http.MethodPost, path: "/api/v1/platform/rice-proposals", body: `{"title":"Valid","description":"body","population":"active_users","window":"24h"}`, wantStatus: http.StatusCreated},
		{name: "list", method: http.MethodGet, path: "/api/v1/platform/rice-proposals?limit=100", wantStatus: http.StatusOK},
		{name: "get", method: http.MethodGet, path: "/api/v1/platform/rice-proposals/" + proposalID, wantStatus: http.StatusOK},
		{name: "patch", method: http.MethodPatch, path: "/api/v1/platform/rice-proposals/" + proposalID, body: `{"title":"Valid","description":"body","expectedRevision":1}`, wantStatus: http.StatusOK},
		{name: "reach", method: http.MethodPut, path: "/api/v1/platform/rice-proposals/" + proposalID + "/reach", body: `{"population":"active_users","window":"24h","expectedRevision":1}`, wantStatus: http.StatusOK},
		{name: "scores", method: http.MethodPut, path: "/api/v1/platform/rice-proposals/" + proposalID + "/scores", body: `{"impact":2,"confidence":80,"effort":4,"expectedRevision":1}`, wantStatus: http.StatusOK},
		{name: "finalize", method: http.MethodPost, path: "/api/v1/platform/rice-proposals/" + proposalID + "/finalize", body: `{"expectedRevision":1}`, wantStatus: http.StatusOK},
		{name: "revisions", method: http.MethodGet, path: "/api/v1/platform/rice-proposals/" + proposalID + "/revisions?limit=100", wantStatus: http.StatusOK},
	}
	for _, route := range routes {
		t.Run(route.name, func(t *testing.T) {
			t.Run("unauthenticated", func(t *testing.T) {
				fixture := newRiceAuthFixture(nil, errors.New("invalid token"), nil, false)
				if response := fixture.request(t, route.method, route.path, route.body); response.Code != http.StatusUnauthorized {
					t.Fatalf("status = %d, want 401", response.Code)
				}
				if len(fixture.store.calls) != 0 {
					t.Fatal("unauthenticated platform request reached the store")
				}
			})
			t.Run("all org permissions are not platform admin", func(t *testing.T) {
				identity := &authn.Identity{Subject: "org-operator", Organizations: []string{"a"}, ActorClass: serverTypes.ActorClassHuman}
				fixture := newRiceAuthFixture(identity, nil, map[string]bool{"analytics.read": true, "analytics.rice.draft": true, "analytics.rice.finalize": true}, false)
				response := fixture.request(t, route.method, route.path, route.body)
				if response.Code != http.StatusForbidden {
					t.Fatalf("status = %d, want 403: %s", response.Code, response.Body.String())
				}
				assertRiceResponsePrivacy(t, response)
				if len(fixture.store.calls) != 0 {
					t.Fatal("non-admin request reached the store")
				}
			})
			t.Run("platform admin succeeds", func(t *testing.T) {
				identity := &authn.Identity{Subject: "inari-admin", ActorClass: serverTypes.ActorClassHuman}
				fixture := newRiceAuthFixture(identity, nil, nil, true)
				response := fixture.request(t, route.method, route.path, route.body)
				if response.Code != route.wantStatus {
					t.Fatalf("status = %d, want %d: %s", response.Code, route.wantStatus, response.Body.String())
				}
				assertRiceResponsePrivacy(t, response)
			})
		})
	}
}
