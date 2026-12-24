package agentfleet

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCandidateCommandRequiresBaselineManifest(t *testing.T) {
	err := RunCLI(context.Background(), []string{
		"candidate", "--execute", "--run-id", "e2e-candidate-load", "--org-id", "org:e2e",
	})
	if err == nil || !strings.Contains(err.Error(), "baseline manifest") {
		t.Fatalf("candidate without baseline manifest error = %v", err)
	}
}

func TestDiagnostic200CommandRequiresBaselineManifest(t *testing.T) {
	err := RunCLI(context.Background(), []string{
		"diagnostic", "--execute", "--profile", "200", "--run-id", "e2e-diagnostic-load", "--org-id", "org:e2e",
	})
	if err == nil || !strings.Contains(err.Error(), "baseline manifest") {
		t.Fatalf("diagnostic-200 without baseline manifest error = %v", err)
	}
}

func completeCleanupEvidence() CleanupEvidence {
	return CleanupEvidence{
		GeneratorsStopped: true, IdentitiesDeleted: true, FixturesDeleted: true, TuplesDeleted: true,
		ResetRestored: true, ReplicasRestored: true, NodesRestored: true, FinalHealth: true,
	}
}

func writeBaselineManifest(t *testing.T, shapeSHA string) string {
	t.Helper()
	manifest := RunManifest{
		SchemaVersion: "v1", RunID: "e2e-baseline-load", Mode: "pre-cleanup-baseline",
		BaselineSHA: strings.Repeat("a", 40), BaselineImageDigest: "sha256:" + strings.Repeat("b", 64),
		ProtocolIdentities: 100, Shape: ShapeSummary{Source: "real-agent", SHA256: shapeSHA},
		Cleanup: completeCleanupEvidence(),
	}
	for index, scenario := range ApprovedScenarios() {
		started := time.Date(2026, 12, 24, index, 0, 0, 0, time.UTC)
		verdict := "PASS"
		if scenario.ID == "S2" {
			verdict = "FAIL" // A complete failed baseline remains a valid comparison.
		}
		manifest.Scenarios = append(manifest.Scenarios, ScenarioResult{
			ID: scenario.ID, StartedAt: started, EndedAt: started.Add(time.Minute), Verdict: verdict,
		})
	}
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := WriteRunManifest(path, manifest, nil); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadBaselineManifestAcceptsCompleteFailedBaseline(t *testing.T) {
	shape := validCapturedShape()
	path := writeBaselineManifest(t, shape.SHA256)
	reference, err := LoadBaselineManifest(path)
	if err != nil {
		t.Fatalf("complete baseline with a failed scenario rejected: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if reference.RunID != "e2e-baseline-load" || reference.ShapeSHA256 != shape.SHA256 || len(reference.ManifestSHA256) != 64 {
		t.Fatalf("invalid baseline reference %+v", reference)
	}
	if len(raw) == 0 {
		t.Fatal("baseline manifest is empty")
	}
}

func TestLoadBaselineManifestRejectsIncompleteCleanup(t *testing.T) {
	path := writeBaselineManifest(t, validCapturedShape().SHA256)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var manifest RunManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	manifest.Cleanup.FinalHealth = false
	if err := WriteRunManifest(path, manifest, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBaselineManifest(path); err == nil || !strings.Contains(err.Error(), "cleanup") {
		t.Fatalf("incomplete baseline cleanup error = %v", err)
	}
}

func TestCandidateRejectsShapeMismatchBeforePreflight(t *testing.T) {
	baselineShape := validCapturedShape()
	baselinePath := writeBaselineManifest(t, baselineShape.SHA256)
	candidateShape := baselineShape
	candidateShape.Capabilities[0].Name = "different.example.io"
	candidateShape = sealCapturedShape(candidateShape)
	shapePath := filepath.Join(t.TempDir(), "candidate-shape.json")
	if err := WritePrivateJSON(shapePath, candidateShape); err != nil {
		t.Fatal(err)
	}
	orchestrator := &Orchestrator{opts: LiveOptions{ShapePath: shapePath}}
	err := orchestrator.RunCandidate(context.Background(), baselinePath)
	if err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("candidate shape mismatch error = %v", err)
	}
}

func TestCandidateManifestBindsTargetAndBaseline(t *testing.T) {
	orchestrator := &Orchestrator{mode: "candidate", opts: LiveOptions{
		RunID: "e2e-candidate-load",
		Preflight: PreflightConfig{
			TargetSHA: strings.Repeat("a", 40), TargetImageDigest: "sha256:" + strings.Repeat("b", 64),
		},
		BaselineRunID: "e2e-baseline-load", BaselineManifestSHA256: strings.Repeat("c", 64),
	}}
	manifest := orchestrator.manifest()
	if err := validateCandidateProvenance(manifest); err != nil {
		t.Fatalf("candidate manifest provenance rejected: %v", err)
	}
}
