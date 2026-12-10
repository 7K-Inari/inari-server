package tenancy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPlatformAdminSubjectControlCharacterReturns400(t *testing.T) {
	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			var requests atomic.Int64
			keycloak := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.URL.Path == "/realms/inari/protocol/openid-connect/token" {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":300}`))
					return
				}
				w.WriteHeader(http.StatusInternalServerError)
			}))
			t.Cleanup(keycloak.Close)

			svc := NewService(nil, NewKeycloakAdmin(keycloak.URL, "inari", "admin", "secret"), NewStore(), nil)
			server := newPlatformTestServer(t, svc, true)
			response := testTokenReq(t, method,
				server.URL+"/api/v1/platform/admins/"+url.PathEscape("user\nbad"), "")
			body, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != http.StatusBadRequest {
				t.Errorf("control-character subject status = %d, want 400; body = %s", response.StatusCode, body)
			}
			if !strings.Contains(string(body), "subject must not contain control characters") {
				t.Errorf("control-character subject detail = %s", body)
			}
			if got := requests.Load(); got != 0 {
				t.Errorf("Keycloak requests = %d, want 0 before validation", got)
			}
			for _, marker := range []string{"invalid control character", "keycloak", "token request", "net/http"} {
				if strings.Contains(strings.ToLower(string(body)), marker) {
					t.Errorf("control-character subject response leaks %q: %s", marker, body)
				}
			}
		})
	}
}
