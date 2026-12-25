package agentfleet

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDirectedSummaryRequiresAuthenticatedRealListener(t *testing.T) {
	tokenPath := filepath.Join(t.TempDir(), "control-token")
	if err := os.WriteFile(tokenPath, []byte("mounted-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:18401")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer mounted-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"agents":[{"clusterId":"cluster-1","connections":1,"messages":{"inari.agent.status-update.v1":2}}]}`))
	})}
	go func() { _ = server.Serve(listener) }()
	defer func() {
		if err := server.Close(); err != nil {
			t.Errorf("close summary server: %v", err)
		}
	}()
	summary, err := waitDirectedSummary(context.Background(), "127.0.0.1:18401", tokenPath, time.Second)
	if err != nil {
		t.Fatalf("valid summary rejected: %v", err)
	}
	if summary.Connections != 1 || directedMessageCount(summary) != 2 {
		t.Fatalf("summary counts = %+v", summary)
	}
}
