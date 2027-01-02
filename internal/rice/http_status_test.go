package rice

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/adoption"
	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	serverTypes "github.com/7K-Inari/inari-server/internal/types"
	"github.com/google/uuid"
)

type routeHTTPStore struct{ fakeHTTPStore }

func (s *routeHTTPStore) Create(context.Context, CreateInput) (Proposal, error) {
	s.calls = append(s.calls, "create")
	return s.proposal, nil
}
func (s *routeHTTPStore) UpdateDraft(context.Context, string, string, uuid.UUID, int64, string, string, string) (Proposal, error) {
	s.calls = append(s.calls, "updateDraft")
	return s.proposal, nil
}
func (s *routeHTTPStore) RefreshReach(context.Context, string, string, uuid.UUID, int64, string, adoption.Window, string) (Proposal, error) {
	s.calls = append(s.calls, "refreshReach")
	return s.proposal, nil
}
func (s *routeHTTPStore) UpdateScores(context.Context, string, string, uuid.UUID, int64, float64, int, float64, string) (Proposal, error) {
	s.calls = append(s.calls, "updateScores")
	return s.proposal, nil
}
func (s *routeHTTPStore) Finalize(context.Context, string, string, uuid.UUID, int64, string) (Proposal, error) {
	s.calls = append(s.calls, "finalize")
	return s.proposal, nil
}

type routeHTTPAuthorization struct{}

func (routeHTTPAuthorization) AuthorizeOrganization(context.Context, string, string) (*serverTypes.Organization, *authn.Identity, error) {
	return &serverTypes.Organization{ID: "org:a", Slug: "a"}, &authn.Identity{Subject: "operator"}, nil
}
func (routeHTTPAuthorization) AuthorizePlatform(context.Context) (*authn.Identity, error) {
	return &authn.Identity{Subject: "admin"}, nil
}

type routeIdentityValidator struct{}

func (routeIdentityValidator) Validate(context.Context, string) (*authn.Identity, error) {
	return &authn.Identity{Subject: "operator", Organizations: []string{"a"}, ActorClass: serverTypes.ActorClassHuman}, nil
}

func TestRiceHTTPSuccessStatuses(t *testing.T) {
	proposalID := uuid.New()
	proposal := Proposal{ID: proposalID, OwnerScope: "organization", OrgID: "org:a", Title: "Valid", Description: "body",
		Status: "draft", CurrentRevision: 1, CreatedAt: time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
		Head: Revision{Revision: 1, Title: "Valid", Description: "body", Status: "draft"}}
	store := &routeHTTPStore{fakeHTTPStore{proposal: proposal, ownerScope: "organization", ownerOrgID: "org:a",
		listItems: []Proposal{proposal}, revisionItems: []Revision{{Revision: 1, Title: "Valid"}}}}
	router, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), routeIdentityValidator{}, nil)
	handler := &Handler{store: store, auth: routeHTTPAuthorization{}}
	handler.RegisterRoutes(api)
	collectionBody := `{"title":"Valid","description":"body","population":"active_users","window":"24h"}`
	patchBody := `{"title":"Valid","description":"body","expectedRevision":1}`
	reachBody := `{"population":"active_users","window":"24h","expectedRevision":1}`
	scoresBody := `{"impact":2,"confidence":80,"effort":4,"expectedRevision":1}`
	finalizeBody := `{"expectedRevision":1}`
	itemPath := "/api/v1/tenants/a/rice-proposals/" + proposalID.String()
	platformItemPath := "/api/v1/platform/rice-proposals/" + proposalID.String()
	tests := []struct {
		name, method, path, body string
		wantStatus               int
	}{
		{name: "organization create", method: http.MethodPost, path: "/api/v1/tenants/a/rice-proposals", body: collectionBody, wantStatus: http.StatusCreated},
		{name: "platform create", method: http.MethodPost, path: "/api/v1/platform/rice-proposals", body: collectionBody, wantStatus: http.StatusCreated},
		{name: "organization list", method: http.MethodGet, path: "/api/v1/tenants/a/rice-proposals", wantStatus: http.StatusOK},
		{name: "platform list", method: http.MethodGet, path: "/api/v1/platform/rice-proposals", wantStatus: http.StatusOK},
		{name: "organization revisions", method: http.MethodGet, path: itemPath + "/revisions", wantStatus: http.StatusOK},
		{name: "platform revisions", method: http.MethodGet, path: platformItemPath + "/revisions", wantStatus: http.StatusOK},
		{name: "organization get", method: http.MethodGet, path: itemPath, wantStatus: http.StatusOK},
		{name: "platform get", method: http.MethodGet, path: platformItemPath, wantStatus: http.StatusOK},
		{name: "organization patch", method: http.MethodPatch, path: itemPath, body: patchBody, wantStatus: http.StatusOK},
		{name: "platform patch", method: http.MethodPatch, path: platformItemPath, body: patchBody, wantStatus: http.StatusOK},
		{name: "organization reach", method: http.MethodPut, path: itemPath + "/reach", body: reachBody, wantStatus: http.StatusOK},
		{name: "platform reach", method: http.MethodPut, path: platformItemPath + "/reach", body: reachBody, wantStatus: http.StatusOK},
		{name: "organization scores", method: http.MethodPut, path: itemPath + "/scores", body: scoresBody, wantStatus: http.StatusOK},
		{name: "platform scores", method: http.MethodPut, path: platformItemPath + "/scores", body: scoresBody, wantStatus: http.StatusOK},
		{name: "organization finalize", method: http.MethodPost, path: itemPath + "/finalize", body: finalizeBody, wantStatus: http.StatusOK},
		{name: "platform finalize", method: http.MethodPost, path: platformItemPath + "/finalize", body: finalizeBody, wantStatus: http.StatusOK},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, test.path, strings.NewReader(test.body))
			request.Header.Set("Authorization", "Bearer test-token")
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", response.Code, test.wantStatus, response.Body.String())
			}
			if test.name != "organization list" && test.name != "platform list" && !strings.Contains(response.Body.String(), proposalID.String()) &&
				!strings.Contains(test.name, "revisions") {
				t.Errorf("response body lacks proposal ID %s: %s", proposalID, response.Body.String())
			}
		})
	}
}
