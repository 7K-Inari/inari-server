package agentfleet

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDirectedStreamRequiresDistinctPodsBeforePreflight(t *testing.T) {
	orchestrator := &Orchestrator{}
	err := orchestrator.RunDisruption(context.Background(), "directed-stream")
	if err == nil || !strings.Contains(err.Error(), "distinct selected server pods") {
		t.Fatalf("directed-stream without pod selection error = %v", err)
	}
}

func validDirectedPair() (DirectedEndpoint, DirectedEndpoint) {
	now := time.Now().UTC().Add(5 * time.Minute)
	a := DirectedEndpoint{
		SchemaVersion: DirectedEndpointSchema, Purpose: DirectedEndpointPurpose,
		RunID: "e2e-directed-load", DatasetSHA256: strings.Repeat("a", 64), ShapeSHA256: strings.Repeat("b", 64),
		TargetSHA: strings.Repeat("c", 40), TargetImageDigest: "sha256:" + strings.Repeat("d", 64),
		Namespace: ExpectedNamespace, PublicControlPlane: "https://" + ExpectedAgentIngress,
		EndpointID: "server-a", ClusterID: "e2e-directed-load-c000", ShardIndex: 0, ShardCount: 100,
		Address: "http://127.0.0.1:18301", ControlAddress: "127.0.0.1:18401",
		TargetRefSHA256: strings.Repeat("e", 64), RawSHA256: strings.Repeat("1", 64), ExpiresAt: now,
	}
	b := a
	b.EndpointID = "server-b"
	b.Address = "http://127.0.0.1:18302"
	b.ControlAddress = "127.0.0.1:18402"
	b.TargetRefSHA256 = strings.Repeat("f", 64)
	b.RawSHA256 = strings.Repeat("2", 64)
	return a, b
}

func TestValidateDirectedEndpointPair(t *testing.T) {
	a, b := validDirectedPair()
	if err := ValidateDirectedEndpointPair(a, b, time.Now().UTC()); err != nil {
		t.Fatalf("valid pair rejected: %v", err)
	}
	b.RunID = "e2e-other-load"
	if err := ValidateDirectedEndpointPair(a, b, time.Now().UTC()); err == nil {
		t.Fatal("mismatched run IDs passed")
	}
	a, b = validDirectedPair()
	b.RawSHA256 = a.RawSHA256
	if err := ValidateDirectedEndpointPair(a, b, time.Now().UTC()); err == nil {
		t.Fatal("identical raw mapping digests passed")
	}
}

func validDirectedReport() DirectedStreamReport {
	start := time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC)
	return DirectedStreamReport{
		Status: "PASS", ClaimScope: DirectedClaimScope, OwnershipGateSatisfied: false,
		DatasetSHA256: strings.Repeat("a", 64), ShapeSHA256: strings.Repeat("b", 64), AgentBinarySHA256: strings.Repeat("c", 64),
		MappingSHA256: map[string]string{"server-a": strings.Repeat("1", 64), "server-b": strings.Repeat("2", 64)},
		Observations: []DirectedOwnerObservation{
			{Sequence: 1, EndpointID: "server-a", OwnerMatched: true, Live: true, SessionGenerationSHA256: strings.Repeat("3", 64), ObservedAt: start},
			{Sequence: 2, EndpointID: "server-b", OwnerMatched: true, Live: true, SessionGenerationSHA256: strings.Repeat("4", 64), ObservedAt: start.Add(time.Second)},
		},
		RealConnectionCount: 2, RealMessageCount: 100, DistinctTargetProof: true,
	}
}

func TestEvaluateDirectedStreamReport(t *testing.T) {
	report := validDirectedReport()
	if err := EvaluateDirectedStreamReport(report); err != nil {
		t.Fatalf("valid directed report rejected: %v", err)
	}
	report.Observations[1].SessionGenerationSHA256 = report.Observations[0].SessionGenerationSHA256
	if err := EvaluateDirectedStreamReport(report); err == nil {
		t.Fatal("duplicate generation passed")
	}
	report = validDirectedReport()
	report.Observations[1].OwnerMatched = false
	if err := EvaluateDirectedStreamReport(report); err == nil {
		t.Fatal("wrong owner passed")
	}
	report = validDirectedReport()
	report.Observations = append(report.Observations, report.Observations[1])
	if err := EvaluateDirectedStreamReport(report); err == nil {
		t.Fatal("third ownership change passed")
	}
}

func TestDirectedServiceEvidenceDoesNotPromoteOwnershipGate(t *testing.T) {
	report := validDirectedReport()
	globalA, globalB, localA, localB := 1.0, 1.0, 0.0, 1.0
	report.ServiceMetrics = &DirectedServiceMetricEvidence{
		Endpoints: []ServiceEndpointEvidence{
			{EndpointID: "server-a", GlobalSessions: &globalA, LocalSessions: &localA, OwnershipSamples: 1},
			{EndpointID: "server-b", GlobalSessions: &globalB, LocalSessions: &localB},
		},
		DatabaseCount: 1, MaxGlobalSessions: 1, GlobalMatchesDB: true, GlobalValuesAgree: true,
		StaleLocalDrained: true, OwnershipObserved: true,
	}
	if err := EvaluateDirectedStreamReport(report); err != nil {
		t.Fatalf("optional service evidence changed the directed gate: %v", err)
	}
	if report.OwnershipGateSatisfied || report.ClaimScope != DirectedClaimScope {
		t.Fatalf("service evidence promoted claim scope: %+v", report)
	}
}

func TestDirectedManifestNeverPromotesOwnership(t *testing.T) {
	report := validDirectedReport()
	manifest := RunManifest{
		SchemaVersion: "v1", RunID: "e2e-directed-load", Mode: DirectedStreamCase,
		TargetSHA: strings.Repeat("c", 40), TargetImageDigest: "sha256:" + strings.Repeat("d", 64),
		DirectedStream: &report,
	}
	if err := WriteRunManifest(filepath.Join(t.TempDir(), "manifest.json"), manifest, nil); err != nil {
		t.Fatalf("valid directed manifest rejected: %v", err)
	}
	report.OwnershipGateSatisfied = true
	if err := WriteRunManifest(filepath.Join(t.TempDir(), "manifest.json"), manifest, nil); err == nil {
		t.Fatal("directed transport was promoted to ownership")
	}
}

func TestDirectedStreamRejectsBadBinaryBeforePreflight(t *testing.T) {
	shapePath := writeGuardShape(t, validCapturedShape())
	opts := validGuardOptions(t, shapePath)
	opts.RunID = "e2e-directed-load"
	opts.ServerPodA, opts.ServerPodB = "server-pod-a", "server-pod-b"
	binary := filepath.Join(t.TempDir(), "agentfleet")
	if err := os.WriteFile(binary, []byte("binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	opts.DirectedExecutor = &ProcessDirectedStreamExecutor{AgentBinary: binary, AgentBinarySHA256: strings.Repeat("0", 64)}
	runner := &unexpectedRunner{}
	opts.Runner = runner
	orchestrator := &Orchestrator{opts: opts}
	err := orchestrator.RunDisruption(context.Background(), DirectedStreamCase)
	if err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("wrong binary digest error = %v", err)
	}
	if runner.calls != 0 {
		t.Fatalf("wrong binary caused %d runner calls", runner.calls)
	}
}

func TestDisruptionCLIRejectsPodFlagsOutsideDirected(t *testing.T) {
	err := liveCLI(context.Background(), "disruption", []string{
		"--execute", "--case", EventRecoveryCase, "--server-pod-a", "server-pod-a",
	})
	if err == nil || !strings.Contains(err.Error(), "only for directed-stream") {
		t.Fatalf("pod flags outside directed-stream error = %v", err)
	}
}
