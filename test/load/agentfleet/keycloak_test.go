package agentfleet

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestKeycloakManagerProvisionsRealShapeTagsAndDeletes(t *testing.T) {
	var tagged bool
	var deleted bool
	mux := http.NewServeMux()
	mux.HandleFunc("/realms/inari/protocol/openid-connect/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"access_token":"admin-token","expires_in":60}`)
	})
	mux.HandleFunc("/admin/realms/inari/clients", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			if body["clientId"] != "cluster-e2e-run-load-c000" {
				t.Errorf("unexpected client body: %v", body["clientId"])
			}
			w.WriteHeader(http.StatusCreated)
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `[{"id":"uuid-1","clientId":"cluster-e2e-run-load-c000","attributes":{}}]`)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/admin/realms/inari/clients/uuid-1/client-secret", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"value":"mounted-secret"}`)
	})
	mux.HandleFunc("/admin/realms/inari/clients/uuid-1", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPut:
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			attributes, _ := body["attributes"].(map[string]any)
			runTag, runIsString := attributes["agentfleet_run_id"].(string)
			fixtureTag, fixtureIsString := attributes["agentfleet_fixture"].(string)
			tagged = runIsString && fixtureIsString && runTag == "e2e-run-load" && fixtureTag == "agentfleet"
			w.WriteHeader(http.StatusNoContent)
		case http.MethodDelete:
			deleted = true
			w.WriteHeader(http.StatusNoContent)
		}
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	fixture, err := GenerateFleet(validCapturedShape(), "e2e-run-load", "org:e2e")
	if err != nil {
		t.Fatal(err)
	}
	fixture.Clusters = fixture.Clusters[:1]
	manager := NewKeycloakManager(KeycloakConfig{
		BaseURL: server.URL, Realm: "inari", AdminClientID: "admin", AdminSecret: "secret", ControlPlane: "https://inari-e2e.7kgroup.org",
	})
	identities, err := manager.ProvisionClusters(context.Background(), fixture)
	if err != nil {
		t.Fatal(err)
	}
	if len(identities) != 1 || identities[0].ClientSecret != "mounted-secret" || identities[0].TokenURL != server.URL+"/realms/inari/protocol/openid-connect/token" {
		t.Fatalf("unexpected identities: %+v", identities)
	}
	if !tagged {
		t.Fatal("Keycloak client was not run-tagged")
	}
	if err := manager.DeleteClient(context.Background(), "cluster-e2e-run-load-c000"); err != nil {
		t.Fatal(err)
	}
	if !deleted {
		t.Fatal("Keycloak client was not deleted")
	}
}
