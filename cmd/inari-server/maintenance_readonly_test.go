package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/7K-Inari/inari-server/internal/config"
	"github.com/7K-Inari/inari-server/internal/db"
)

type writeRejectingOpenFGA struct {
	mu     sync.Mutex
	writes []string
	store  bool
}

func (f *writeRejectingOpenFGA) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		f.mu.Lock()
		f.writes = append(f.writes, r.Method+" "+r.URL.Path)
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = fmt.Fprint(w, `{"code":"internal_error","message":"write forbidden"}`)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/stores":
		if f.store {
			_, _ = fmt.Fprint(w, `{"stores":[{"id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","name":"inari","created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}],"continuation_token":""}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"stores":[],"continuation_token":""}`)
	case "/stores/01ARZ3NDEKTSV4RRFFQ69G5FAV/authorization-models":
		_, _ = fmt.Fprint(w, `{"authorization_models":[],"continuation_token":""}`)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprint(w, `{"code":"not_found","message":"not found"}`)
	}
}

func (f *writeRejectingOpenFGA) recordedWrites() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.writes...)
}

func TestAuthorizationRebuildRetainsOpenFGABootstrap(t *testing.T) {
	fake := &writeRejectingOpenFGA{}
	server := httptest.NewServer(fake)
	defer server.Close()
	cfg := &config.Config{
		DeploymentProfile: "development",
		OpenFGAAPIURL:     server.URL,
		OpenFGAStoreName:  "inari",
	}
	request := maintenanceRequest{operation: "authz-rebuild", confirmBackup: true, confirmWritersStopped: true}
	err := runAuthorizationMaintenance(context.Background(), cfg, &db.DB{}, request, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "create store") {
		t.Fatalf("rebuild error = %v, want bootstrap create-store attempt", err)
	}
	writes := fake.recordedWrites()
	if len(writes) == 0 {
		t.Fatal("rebuild did not attempt the required store bootstrap")
	}
	for _, write := range writes {
		if write != "POST /stores" {
			t.Fatalf("rebuild performed unexpected OpenFGA writes: %v", writes)
		}
	}
}

func TestAuthorizationVerifyDoesNotCreateStoreOrModel(t *testing.T) {
	for _, tc := range []struct {
		name      string
		store     bool
		wantError string
	}{
		{name: "missing store", wantError: `store "inari" not found`},
		{name: "missing pinned model", store: true, wantError: "compatible authorization model not found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &writeRejectingOpenFGA{store: tc.store}
			server := httptest.NewServer(fake)
			defer server.Close()
			cfg := &config.Config{
				DeploymentProfile: "development",
				OpenFGAAPIURL:     server.URL,
				OpenFGAStoreName:  "inari",
			}
			err := runAuthorizationMaintenance(context.Background(), cfg, &db.DB{}, maintenanceRequest{operation: "authz-verify"}, io.Discard)
			if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("verify error = %v, want substring %q", err, tc.wantError)
			}
			if writes := fake.recordedWrites(); len(writes) != 0 {
				t.Fatalf("verify performed OpenFGA writes: %v", writes)
			}
		})
	}
}
