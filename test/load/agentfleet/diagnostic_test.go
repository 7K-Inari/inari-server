package agentfleet

import (
	"strings"
	"testing"
)

func TestDiagnostic200ScenarioIsPinned(t *testing.T) {
	scenarios := Diagnostic200Scenarios()
	if len(scenarios) != 1 {
		t.Fatalf("diagnostic scenario count = %d, want 1", len(scenarios))
	}
	scenario := scenarios[0]
	if scenario.ID != "S2" || scenario.Agents != 200 || scenario.Instances != 10000 || scenario.ActiveSyncs != 100 || scenario.SyncTimeoutSeconds != 120 {
		t.Fatalf("diagnostic-200 profile changed: %+v", scenario)
	}
	if scenario.AckP95MS != 2000 || scenario.AckP99MS != 5000 {
		t.Fatalf("diagnostic ACK measurements changed: %+v", scenario)
	}
}

func TestDiagnostic200RequiresSeparateCapacityApproval(t *testing.T) {
	cfg := validPreflight()
	cfg.TargetSHA, cfg.TargetImageDigest = strings.Repeat("a", 40), "sha256:"+strings.Repeat("b", 64)
	cfg.RequiredAgents = 200
	if err := ValidatePreflight(cfg); err == nil || !strings.Contains(err.Error(), "200-agent capacity") {
		t.Fatalf("200-agent capacity without diagnostic approval error = %v", err)
	}
	cfg.DiagnosticCapacityApproved = true
	if err := ValidatePreflight(cfg); err != nil {
		t.Fatalf("approved diagnostic capacity rejected: %v", err)
	}
}

func TestDiagnostic200ManifestBindsTargetAndBaseline(t *testing.T) {
	orchestrator := &Orchestrator{mode: "diagnostic-200", opts: LiveOptions{
		RunID: "e2e-diagnostic-load",
		Preflight: PreflightConfig{
			TargetSHA: strings.Repeat("a", 40), TargetImageDigest: "sha256:" + strings.Repeat("b", 64),
		},
		BaselineRunID: "e2e-baseline-load", BaselineManifestSHA256: strings.Repeat("c", 64),
	}}
	manifest := orchestrator.manifest()
	if err := validateCandidateProvenance(manifest); err != nil {
		t.Fatalf("diagnostic manifest provenance rejected: %v", err)
	}
}
