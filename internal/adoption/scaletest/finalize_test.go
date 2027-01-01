package scaletest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDockerStatsPeakRequiresCurrentRunAndValidSamples(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "docker-stats.jsonl")
	valid := `{"schemaVersion":"adoption-scale-docker-stats/v1","runId":"run-a","profile":"smoke-v1"}` + "\n" +
		`{"MemUsage":"10MiB / 3GiB"}` + "\n" + `{"MemUsage":"20MiB / 3GiB"}` + "\n"
	if err := os.WriteFile(path, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	peak, samples, err := dockerStatsPeak(path, "run-a", "smoke-v1")
	if err != nil || samples != 2 || peak != 20<<20 {
		t.Fatalf("peak/samples = %d/%d, err=%v", peak, samples, err)
	}
	if _, _, err := dockerStatsPeak(path, "run-b", "smoke-v1"); err == nil {
		t.Fatal("stats from another run were accepted")
	}
	if err := os.WriteFile(path, []byte(valid+`{"MemUsage":"not-a-size"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := dockerStatsPeak(path, "run-a", "smoke-v1"); err == nil {
		t.Fatal("malformed stats sample was silently accepted")
	}
}

func TestArtifactIndexIsCompleteAndFailsOnContentRewrite(t *testing.T) {
	directory := t.TempDir()
	for _, name := range append([]string{"run.json"}, requiredSupportingArtifacts...) {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(name+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := WriteAndValidateArtifactIndex(directory); err != nil {
		t.Fatalf("write valid artifact index: %v", err)
	}
	if err := ValidateArtifactIndex(directory); err != nil {
		t.Fatalf("validate artifact index: %v", err)
	}
	if err := os.WriteFile(filepath.Join(directory, "adoption.log"), []byte("rewritten\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateArtifactIndex(directory); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("content rewrite error = %v", err)
	}
	if err := os.Remove(filepath.Join(directory, "rice.log")); err != nil {
		t.Fatal(err)
	}
	if err := ValidateArtifactIndex(directory); err == nil {
		t.Fatal("missing required artifact was accepted")
	}
}

func TestRunnerCleanupRequiresMatchingSchemaAndBinding(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cleanup.json")
	encoded := `{"schemaVersion":"adoption-scale-cleanup/v1","runId":"run-a","profile":"smoke-v1"}`
	if err := os.WriteFile(path, []byte(encoded), 0o600); err != nil {
		t.Fatal(err)
	}
	cleanup, err := readRunnerCleanup(path)
	if err != nil || cleanup.RunID != "run-a" {
		t.Fatalf("cleanup = %+v, err=%v", cleanup, err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(encoded, "run-a", "run-b", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	cleanup, err = readRunnerCleanup(path)
	if err != nil || cleanup.RunID != "run-b" {
		t.Fatalf("changed cleanup = %+v, err=%v", cleanup, err)
	}
}
