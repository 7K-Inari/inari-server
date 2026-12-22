package tenancy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDeleteGroupDoesNotSwallowResolutionFailures(t *testing.T) {
	for _, tt := range []struct {
		name    string
		status  int
		groups  any
		wantErr bool
	}{
		{name: "absent", status: 200, groups: []map[string]any{}, wantErr: false},
		{name: "server failure", status: 500, wantErr: true},
		{name: "forbidden", status: 403, wantErr: true},
		{name: "malformed", status: 200, groups: map[string]string{"unexpected": "shape"}, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/realms/inari/protocol/openid-connect/token":
					_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "token", "expires_in": 300})
				case "/admin/realms/inari/groups":
					if tt.groups == nil {
						w.WriteHeader(tt.status)
						return
					}
					if tt.status != 200 {
						w.WriteHeader(tt.status)
						return
					}
					_ = json.NewEncoder(w).Encode(tt.groups)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			admin := NewKeycloakAdmin(srv.URL, "inari", "client", "secret")
			err := admin.DeleteGroup(context.Background(), "tenant-acme/team")
			if tt.wantErr && err == nil {
				t.Fatal("expected resolution error")
			}
			if !tt.wantErr && !errors.Is(err, ErrGroupNotFound) && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestGroupIDRejectsMissingID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/realms/inari/protocol/openid-connect/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "token", "expires_in": 300})
		case "/admin/realms/inari/groups":
			_ = json.NewEncoder(w).Encode([]map[string]any{{"name": "tenant-acme"}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	admin := NewKeycloakAdmin(srv.URL, "inari", "client", "secret")
	if id, err := admin.GroupID(context.Background(), "tenant-acme"); err == nil || id != "" {
		t.Fatalf("GroupID = %q, %v; want malformed-ID error", id, err)
	}
}

func TestDeleteGroupByIDStatus(t *testing.T) {
	for _, tt := range []struct {
		status  int
		wantErr bool
	}{{204, false}, {404, false}, {403, true}, {500, true}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/realms/inari/protocol/openid-connect/token" {
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "token", "expires_in": 300})
				return
			}
			w.WriteHeader(tt.status)
		}))
		admin := NewKeycloakAdmin(srv.URL, "inari", "client", "secret")
		err := admin.DeleteGroupByID(context.Background(), "group-id")
		srv.Close()
		if tt.wantErr && err == nil {
			t.Fatalf("status %d: expected error", tt.status)
		}
		if !tt.wantErr && err != nil {
			t.Fatalf("status %d: %v", tt.status, err)
		}
	}
}
