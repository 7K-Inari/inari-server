package agentfleet

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCaptureResyncDiagnosticsRetainsPendingAndShardErrors(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	orchestrator := &Orchestrator{opts: LiveOptions{RunID: "e2e-test-load", ArtifactRoot: t.TempDir()}}
	path := orchestrator.captureResyncDiagnostics(map[string]time.Time{"cluster-b": {}, "cluster-a": {}}, map[string]string{"cluster-a": "sum", "cluster-b": "sum"})
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		PendingClusterIDs []string       `json:"pendingClusterIds"`
		PendingCount      int            `json:"pendingCount"`
		ExpectedCount     int            `json:"expectedCount"`
		DatabaseError     string         `json:"databaseError"`
		Shards            map[string]any `json:"shards"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	if report.DatabaseError == "" || report.PendingCount != 2 || report.ExpectedCount != 2 || len(report.Shards) != 4 || len(report.PendingClusterIDs) != 2 || report.PendingClusterIDs[0] != "cluster-a" {
		t.Fatalf("diagnostic report = %+v", report)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("diagnostic mode = %v, err=%v", info.Mode(), err)
	}
}

func TestCaptureSimulatorDiagnosticsWritesProtectedFiles(t *testing.T) {
	bin := t.TempDir()
	kubectl := filepath.Join(bin, "kubectl")
	script := "#!/bin/sh\ncase \"$*\" in\n  *\"get pods\"*) printf '{\"items\":[]}' ;;\n  *\"logs\"*) printf 'diagnostic-log-line' ;;\n  *) exit 1 ;;\nesac\n"
	if err := os.WriteFile(kubectl, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	root := t.TempDir()
	orchestrator := &Orchestrator{opts: LiveOptions{RunID: "e2e-test-load", ArtifactRoot: root}}
	directory := orchestrator.captureSimulatorDiagnostics(context.Background(), "S5", 0)
	for _, suffix := range []string{"pods.json", "current.log", "previous.log"} {
		path := filepath.Join(directory, "simulator-S5-shard-0-"+suffix)
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("diagnostic mode for %s = %o", path, info.Mode().Perm())
		}
	}
}
