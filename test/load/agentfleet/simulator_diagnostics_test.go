package agentfleet

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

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
