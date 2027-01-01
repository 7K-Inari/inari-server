package adoption

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/types"
)

const loginEventID = "1dc40b16-5e52-4b4f-b937-f9b53c036c1d"

type loginHTTPValidator struct{ identity *authn.Identity }

func (v loginHTTPValidator) Validate(context.Context, string) (*authn.Identity, error) {
	return v.identity, nil
}

type recordingLoginApplication struct {
	events   []LoginEvent
	replayed bool
	err      error
}

func (a *recordingLoginApplication) RecordLogin(_ context.Context, event LoginEvent) (bool, error) {
	a.events = append(a.events, event)
	return a.replayed, a.err
}

func newLoginHTTPHandler(identity *authn.Identity, logins LoginApplication) http.Handler {
	resolver := &authorizationTenantResolver{org: &types.Organization{ID: "org:a", Slug: "a", DisplayName: "A"}}
	router, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), loginHTTPValidator{identity: identity}, nil)
	auth := Authorization{Tenants: resolver, Semantic: authorizationSemantic{allowed: true}}
	NewHandler(nil, logins, auth).RegisterRoutes(api)
	return router
}

func serveLogin(router http.Handler, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/a/adoption/activity-events/login", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer test-token")
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	return response
}

func TestLoginBodyIsStrictAndRouteLimited(t *testing.T) {
	valid := fmt.Sprintf(`{"version":"v1","eventId":%q}`, loginEventID)
	atLimit := valid + strings.Repeat(" ", 1024-len(valid))
	overLimit := valid + strings.Repeat(" ", 1025-len(valid))
	identity := &authn.Identity{Subject: "subject-a", Organizations: []string{"a"}, ActorClass: types.ActorClassHuman}
	for _, test := range []struct {
		name       string
		body       string
		wantStatus int
		wantCalls  int
	}{
		{name: "valid", body: valid, wantStatus: http.StatusOK, wantCalls: 1},
		{name: "nil UUID", body: fmt.Sprintf(`{"version":"v1","eventId":"%s"}`, uuid.Nil.String()), wantStatus: http.StatusBadRequest},
		{name: "unknown field", body: fmt.Sprintf(`{"version":"v1","eventId":%q,"unexpected":true}`, loginEventID), wantStatus: http.StatusUnprocessableEntity},
		{name: "trailing JSON document", body: valid + `{}`, wantStatus: http.StatusBadRequest},
		{name: "exact body limit", body: atLimit, wantStatus: http.StatusOK, wantCalls: 1},
		{name: "over body limit", body: overLimit, wantStatus: http.StatusRequestEntityTooLarge},
	} {
		t.Run(test.name, func(t *testing.T) {
			logins := &recordingLoginApplication{}
			response := serveLogin(newLoginHTTPHandler(identity, logins), test.body)
			if response.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", response.Code, test.wantStatus, response.Body.String())
			}
			if len(logins.events) != test.wantCalls {
				t.Fatalf("RecordLogin calls = %d, want %d", len(logins.events), test.wantCalls)
			}
		})
	}
}

func TestAnalyticsCursorBindsWindowAndRejectsEmptyPayload(t *testing.T) {
	cursor := encodeAnalyticsCursor(Window24h, "org:a")
	if got, err := decodeAnalyticsCursor(cursor, Window24h); err != nil || got != "org:a" {
		t.Fatalf("matching analytics cursor decoded=%q err=%v", got, err)
	}
	if _, err := decodeAnalyticsCursor(cursor, Window30d); err == nil {
		t.Fatal("analytics cursor accepted a changed window")
	}
	if _, err := decodeAnalyticsCursor("djE6", Window24h); err == nil {
		t.Fatal("legacy empty analytics cursor was accepted")
	}
}

func TestLoginActorFailuresMapToExplicitHTTPStatus(t *testing.T) {
	identity := &authn.Identity{Subject: "subject-a", Organizations: []string{"a"}, ActorClass: types.ActorClassHuman}
	body := fmt.Sprintf(`{"version":"v1","eventId":%q}`, loginEventID)
	for _, test := range []struct {
		err        error
		wantStatus int
	}{
		{err: ErrLoginActorExcluded, wantStatus: http.StatusForbidden},
		{err: ErrLoginActorUnavailable, wantStatus: http.StatusServiceUnavailable},
	} {
		logins := &recordingLoginApplication{err: test.err}
		response := serveLogin(newLoginHTTPHandler(identity, logins), body)
		if response.Code != test.wantStatus {
			t.Errorf("error %v returned status %d, want %d", test.err, response.Code, test.wantStatus)
		}
	}
}

func TestLoginPropagatesAuthenticatedActorProvenanceAndReplay(t *testing.T) {
	for _, actorClass := range []types.ActorClass{types.ActorClassHuman, types.ActorClassMachine, types.ActorClassUnknown} {
		t.Run(string(actorClass), func(t *testing.T) {
			identity := &authn.Identity{Subject: "subject-a", Organizations: []string{"a"}, ActorClass: actorClass}
			logins := &recordingLoginApplication{replayed: true}
			body := fmt.Sprintf(`{"version":"v1","eventId":%q}`, loginEventID)
			response := serveLogin(newLoginHTTPHandler(identity, logins), body)
			if response.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200; body=%s", response.Code, response.Body.String())
			}
			if len(logins.events) != 1 {
				t.Fatalf("RecordLogin calls = %d, want 1", len(logins.events))
			}
			event := logins.events[0]
			if event.OrgID != "org:a" || event.ActorSubject != identity.Subject || event.ActorClass != actorClass || event.EventID != uuid.MustParse(loginEventID) || event.ContractVersion != "v1" {
				t.Errorf("RecordLogin event = %+v, want authenticated actor/org and v1 UUID", event)
			}
			var output struct {
				Replayed bool `json:"replayed"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &output); err != nil {
				t.Fatal(err)
			}
			if !output.Replayed {
				t.Error("replayed response = false, want true")
			}
		})
	}
}
