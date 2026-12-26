package agentfleet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func testSnapshot(agents []MeasurementAgentCounters) MeasurementSnapshot {
	sort.Slice(agents, func(i, j int) bool { return agents[i].ClusterID < agents[j].ClusterID })
	raw, err := json.Marshal(agents)
	if err != nil {
		panic(err)
	}
	digest := sha256.Sum256(raw)
	return MeasurementSnapshot{CapturedAt: time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC), Agents: agents, SHA256: hex.EncodeToString(digest[:])}
}

func testCounters(cluster string, messages, bytes int64) MeasurementAgentCounters {
	return MeasurementAgentCounters{
		ClusterID: cluster,
		Messages:  map[string]int64{"EVENT_TYPE_CAPABILITY_UPDATE": messages, "EVENT_TYPE_STATUS_UPDATE": messages / 2},
		Bytes:     map[string]int64{"EVENT_TYPE_CAPABILITY_UPDATE": bytes, "EVENT_TYPE_STATUS_UPDATE": bytes / 2},
	}
}

func validClosedEpochEvidence() ClosedEpochEvidence {
	evidence := ClosedEpochEvidence{
		SchemaVersion: ClosedEpochSchemaVersion, RunID: "e2e-s1-load",
		DatasetSHA256: strings.Repeat("a", 64), ShapeSHA256: strings.Repeat("b", 64), SourceSHA: strings.Repeat("c", 40), TargetSHA: strings.Repeat("c", 40),
		TargetImageDigest: strings.Repeat("d", 64), SamplerImageDigest: strings.Repeat("e", 64), TemplateSHA256: strings.Repeat("f", 64),
	}
	for shard := 0; shard < 4; shard++ {
		var before, after []MeasurementAgentCounters
		for i := 0; i < 25; i++ {
			cluster := string(rune('a'+shard)) + "-" + strings.Repeat("x", 2) + "-" + string(rune('a'+i))
			before = append(before, testCounters(cluster, 10, 100))
			after = append(after, testCounters(cluster, 20, 200))
		}
		evidence.Shards = append(evidence.Shards, ClosedEpochShard{
			ShardIndex: shard, RequestedG0: time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC), RequestedG1: time.Date(2026, 12, 25, 19, 0, 0, 0, time.UTC),
			ActualG0: time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC), ActualG1: time.Date(2026, 12, 25, 18, 0, 2, 0, time.UTC), ActiveSeconds: 2,
			ClockUncertaintySeconds: 0.001, Finality: true, C0: testSnapshot(before), C1: testSnapshot(after),
			Evidence: ArtifactReference{URI: "s3://evidence/e2e-s1-load/shard.json", SHA256: strings.Repeat("1", 64), Bytes: 1},
		})
	}
	return evidence
}

func writeClosedEpoch(t *testing.T, evidence ClosedEpochEvidence) string {
	t.Helper()
	raw, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "closed-epoch.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestClosedEpochEvidenceAndExact2xMath(t *testing.T) {
	evidence := validClosedEpochEvidence()
	if _, err := LoadClosedEpochEvidence(writeClosedEpoch(t, evidence)); err != nil {
		t.Fatalf("valid closed-epoch evidence rejected: %v", err)
	}
	rate, err := targetRate(&evidence, "EVENT_TYPE_CAPABILITY_UPDATE")
	if err != nil {
		t.Fatal(err)
	}
	if rate.MessagesPerSecond != 1000 || rate.BytesPerSecond != 10000 {
		t.Fatalf("target rate = %+v, want 1000 messages/s and 10000 bytes/s", rate)
	}
}

func TestClosedEpochRejectsUnmappedFamily(t *testing.T) {
	evidence := validClosedEpochEvidence()
	evidence.Shards[0].C1.Agents[0].Messages["EVENT_TYPE_OTHER"] = 1
	path := writeClosedEpoch(t, evidence)
	if _, err := LoadClosedEpochEvidence(path); err == nil {
		t.Fatal("unmapped successful family passed")
	}
}

func TestClosedEpochRejectsTamperedSnapshot(t *testing.T) {
	evidence := validClosedEpochEvidence()
	evidence.Shards[0].C1.SHA256 = strings.Repeat("0", 64)
	if _, err := LoadClosedEpochEvidence(writeClosedEpoch(t, evidence)); err == nil {
		t.Fatal("tampered snapshot digest passed")
	}
}

func TestClosedEpochRejectsIncompleteBoundariesAndFinality(t *testing.T) {
	cases := map[string]func(*ClosedEpochEvidence){
		"missing requested boundary": func(e *ClosedEpochEvidence) { e.Shards[0].RequestedG1 = time.Time{} },
		"short requested epoch":      func(e *ClosedEpochEvidence) { e.Shards[0].RequestedG1 = e.Shards[0].RequestedG0.Add(time.Minute) },
		"mismatched shard boundary":  func(e *ClosedEpochEvidence) { e.Shards[1].RequestedG1 = e.Shards[1].RequestedG1.Add(time.Second) },
		"non-final shard":            func(e *ClosedEpochEvidence) { e.Shards[0].Finality = false },
		"negative clock uncertainty": func(e *ClosedEpochEvidence) { e.Shards[0].ClockUncertaintySeconds = -1 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			evidence := validClosedEpochEvidence()
			mutate(&evidence)
			if _, err := LoadClosedEpochEvidence(writeClosedEpoch(t, evidence)); err == nil {
				t.Fatal("incomplete closed-epoch evidence passed")
			}
		})
	}
}

func TestEvents2xRejectsMissingInputsBeforeRunner(t *testing.T) {
	runner := &unexpectedRunner{}
	orchestrator := &Orchestrator{opts: LiveOptions{Runner: runner}}
	err := orchestrator.RunDiagnosticEvents2x(context.Background(), "", "")
	if err == nil || !strings.Contains(err.Error(), "closed-epoch") {
		t.Fatalf("missing closed-epoch evidence error = %v", err)
	}
	if runner.calls != 0 {
		t.Fatalf("missing input caused %d runner calls", runner.calls)
	}
}

func TestPayloadStatsUsesCapturedDistribution(t *testing.T) {
	shape := validCapturedShape()
	if _, err := payloadStats(shape, "EVENT_TYPE_CAPABILITY_UPDATE"); err != nil {
		t.Fatal(err)
	}
	if _, err := payloadStats(shape, "EVENT_TYPE_COMMAND_ACK"); err == nil {
		t.Fatal("missing family payload distribution passed")
	}
}

func validFinalMeasurement() (MeasurementStatus, []AgentSummary) {
	evidence := validClosedEpochEvidence()
	shard := evidence.Shards[0]
	g0, g1 := shard.ActualG0, shard.ActualG1
	status := MeasurementStatus{
		SchemaVersion: MeasurementSchemaVersion, RunID: "e2e-events-load", GenerationID: "generation-1",
		State: "FINAL", EvidenceStatus: "FINAL", Finality: true,
		ActualG0: &g0, ActualG1: &g1, ActiveSeconds: 2,
		C0: &shard.C0, C1: &shard.C1, Pending: map[string]int{},
	}
	var summaries []AgentSummary
	for _, counters := range shard.C1.Agents {
		summaries = append(summaries, AgentSummary{
			ClusterID: counters.ClusterID, Messages: maps.Clone(counters.Messages), Bytes: maps.Clone(counters.Bytes),
			SendErrors: counters.SendErrors, CommandEffects: counters.CommandEffects,
			UniqueCommands: counters.UniqueCommands, DuplicateEffects: counters.DuplicateEffects,
		})
	}
	return status, summaries
}

func TestReconcileFinalMeasurement(t *testing.T) {
	status, summaries := validFinalMeasurement()
	if err := reconcileFinalMeasurement(status, summaries); err != nil {
		t.Fatalf("valid final measurement rejected: %v", err)
	}
	status.InvalidReasons = []string{"POST_G1_ADMISSION"}
	if err := reconcileFinalMeasurement(status, summaries); err == nil {
		t.Fatal("post-G1 admission passed finality")
	}
	status, summaries = validFinalMeasurement()
	summaries[0].Messages["EVENT_TYPE_CAPABILITY_UPDATE"]++
	if err := reconcileFinalMeasurement(status, summaries); err == nil {
		t.Fatal("counter mismatch passed finality")
	}
	status, summaries = validFinalMeasurement()
	status.Pending["send"] = 1
	if err := reconcileFinalMeasurement(status, summaries); err == nil {
		t.Fatal("unquiesced send passed finality")
	}
}

func TestEvents2xRejectsTargetMismatchBeforeRunner(t *testing.T) {
	shape := validCapturedShape()
	baselinePath := writeBaselineManifest(t, shape.SHA256)
	evidence := validClosedEpochEvidence()
	evidence.TargetSHA = strings.Repeat("0", 40)
	evidencePath := writeClosedEpoch(t, evidence)
	opts := validGuardOptions(t, writeGuardShape(t, shape))
	runner := &unexpectedRunner{}
	opts.Runner = runner
	orchestrator := &Orchestrator{opts: opts}
	err := orchestrator.RunDiagnosticEvents2x(context.Background(), baselinePath, evidencePath)
	if err == nil || !strings.Contains(err.Error(), "locked shape/target") {
		t.Fatalf("target mismatch error = %v", err)
	}
	if runner.calls != 0 {
		t.Fatalf("target mismatch caused %d runner calls", runner.calls)
	}
}

func TestApplyEventRateMultiplierExactlyHalvesIntervals(t *testing.T) {
	dataset := Dataset{CapabilityIntervalSeconds: 300, StatusIntervalSeconds: 60}
	if err := applyEventRateMultiplier(&dataset, 2); err != nil {
		t.Fatal(err)
	}
	if dataset.CapabilityIntervalSeconds != 150 || dataset.StatusIntervalSeconds != 30 {
		t.Fatalf("intervals = %v/%v, want 150/30", dataset.CapabilityIntervalSeconds, dataset.StatusIntervalSeconds)
	}
	if err := applyEventRateMultiplier(&dataset, 3); err == nil {
		t.Fatal("arbitrary multiplier passed")
	}
	dataset.StatusIntervalSeconds = 0
	if err := applyEventRateMultiplier(&dataset, 2); err == nil {
		t.Fatal("nonpositive interval passed")
	}
}

func TestEvents2xRequiresDiagnosticCapacity(t *testing.T) {
	cfg := validPreflight()
	cfg.Mode = DiagnosticEvents2x
	cfg.TargetSHA, cfg.TargetImageDigest = strings.Repeat("a", 40), "sha256:"+strings.Repeat("b", 64)
	cfg.DiagnosticCapacityApproved = false
	if err := ValidatePreflight(cfg); err == nil || !strings.Contains(err.Error(), "diagnostic capacity") {
		t.Fatalf("missing diagnostic capacity error = %v", err)
	}
	cfg.DiagnosticCapacityApproved = true
	if err := ValidatePreflight(cfg); err != nil {
		t.Fatalf("diagnostic capacity rejected: %v", err)
	}
}

func TestEvents2xCLIRequiresClosedEpochEvidence(t *testing.T) {
	err := liveCLI(context.Background(), "diagnostic", []string{"--execute", "--profile", DiagnosticEvents2x, "--baseline-manifest", "baseline.json"})
	if err == nil || !strings.Contains(err.Error(), "closed-epoch") {
		t.Fatalf("missing closed-epoch CLI input error = %v", err)
	}
}

func TestEvents2xManifestValidation(t *testing.T) {
	report := Events2xReport{
		Status: "COMPLETE", ClaimScope: "diagnostic-only",
		DatasetSHA256: strings.Repeat("a", 64), BaselineDatasetSHA256: strings.Repeat("a", 64), ShapeSHA256: strings.Repeat("b", 64),
		SamplerImageDigest: strings.Repeat("d", 64), TemplateSHA256: strings.Repeat("f", 64),
		TargetRates: map[string]FamilyRate{}, AchievedRates: map[string]FamilyRate{}, PayloadDistribution: map[string]PayloadStats{},
		Shards: []Events2xShardReport{{}, {}, {}, {}},
	}
	manifest := RunManifest{
		SchemaVersion: "v1", RunID: "e2e-events-load", Mode: DiagnosticEvents2x,
		TargetSHA: strings.Repeat("c", 40), TargetImageDigest: "sha256:" + strings.Repeat("d", 64),
		BaselineRunID: "e2e-s1-load", BaselineManifestSHA256: strings.Repeat("1", 64), Events2x: &report,
	}
	if err := WriteRunManifest(filepath.Join(t.TempDir(), "manifest.json"), manifest, nil); err != nil {
		t.Fatalf("valid events-2x manifest rejected: %v", err)
	}
	report.ClaimScope = "ownership"
	if err := WriteRunManifest(filepath.Join(t.TempDir(), "manifest.json"), manifest, nil); err == nil {
		t.Fatal("events-2x was promoted beyond diagnostic scope")
	}
	report = Events2xReport{Status: "COMPLETE", ClaimScope: "diagnostic-only", DatasetSHA256: strings.Repeat("a", 64), BaselineDatasetSHA256: strings.Repeat("a", 64), ShapeSHA256: strings.Repeat("b", 64), SamplerImageDigest: strings.Repeat("d", 64), TemplateSHA256: strings.Repeat("f", 64)}
	manifest.Events2x = &report
	if err := WriteRunManifest(filepath.Join(t.TempDir(), "manifest.json"), manifest, nil); err == nil {
		t.Fatal("COMPLETE with missing shards passed")
	}
}
