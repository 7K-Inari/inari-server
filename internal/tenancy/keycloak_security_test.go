package tenancy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestValidateRealmSecurity(t *testing.T) {
	tests := []struct {
		name     string
		expected int
		realm    map[string]any
		clients  []map[string]any
		wantErr  bool
	}{
		{name: "valid 300", expected: 300, realm: map[string]any{"accessTokenLifespan": 300}, clients: []map[string]any{{"clientId": "a", "attributes": map[string]string{"access.token.lifespan": "300"}}}},
		{name: "valid inherited", expected: 300, realm: map[string]any{"accessTokenLifespan": 300}, clients: []map[string]any{{"clientId": "a", "attributes": map[string]string{}}}},
		{name: "expected above bound", expected: 301, realm: map[string]any{}, wantErr: true},
		{name: "expected zero", expected: 0, realm: map[string]any{}, wantErr: true},
		{name: "realm missing", expected: 300, realm: map[string]any{}, wantErr: true},
		{name: "realm excessive", expected: 300, realm: map[string]any{"accessTokenLifespan": 301}, wantErr: true},
		{name: "realm drift", expected: 200, realm: map[string]any{"accessTokenLifespan": 300}, wantErr: true},
		{name: "client excessive", expected: 300, realm: map[string]any{"accessTokenLifespan": 300}, clients: []map[string]any{{"clientId": "a", "attributes": map[string]string{"access.token.lifespan": "301"}}}, wantErr: true},
		{name: "client above expected", expected: 200, realm: map[string]any{"accessTokenLifespan": 200}, clients: []map[string]any{{"clientId": "a", "attributes": map[string]string{"access.token.lifespan": "300"}}}, wantErr: true},
		{name: "client zero", expected: 300, realm: map[string]any{"accessTokenLifespan": 300}, clients: []map[string]any{{"clientId": "a", "attributes": map[string]string{"access.token.lifespan": "0"}}}, wantErr: true},
		{name: "client negative", expected: 300, realm: map[string]any{"accessTokenLifespan": 300}, clients: []map[string]any{{"clientId": "a", "attributes": map[string]string{"access.token.lifespan": "-1"}}}, wantErr: true},
		{name: "client malformed", expected: 300, realm: map[string]any{"accessTokenLifespan": 300}, clients: []map[string]any{{"clientId": "a", "attributes": map[string]string{"access.token.lifespan": "soon"}}}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/realms/inari/protocol/openid-connect/token":
					_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "token", "expires_in": 300})
				case "/admin/realms/inari":
					_ = json.NewEncoder(w).Encode(tt.realm)
				case "/admin/realms/inari/clients":
					clients := tt.clients
					if clients == nil {
						clients = []map[string]any{}
					}
					_ = json.NewEncoder(w).Encode(clients)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			admin := NewKeycloakAdmin(srv.URL, "inari", "client", "secret")
			err := admin.ValidateRealmSecurity(context.Background(), tt.expected)
			if tt.wantErr && err == nil {
				t.Fatal("expected security error")
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}
