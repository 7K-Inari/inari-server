package scaletest

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func validEvidence() Evidence {
	now := time.Date(2027, time.January, 1, 18, 0, 0, 0, time.UTC)
	phases := NewPhaseCatalog(now.Add(-time.Hour))
	for index := range phases {
		phases[index].Status = "PASS"
		phases[index].Bounds = "test-bounds"
		phases[index].MetricsRecorded = true
		phases[index].FinishedAt = now
		phases[index].DurationMS = 1
	}
	artifacts := make([]Artifact, 0, len(requiredSupportingArtifacts))
	for _, name := range requiredSupportingArtifacts {
		artifacts = append(artifacts, Artifact{Path: name, MediaType: "application/json", Bytes: 1, SHA256: strings.Repeat("0", 64)})
	}
	return Evidence{
		SchemaVersion: "adoption-scale-evidence/v1",
		Run:           Run{ID: "run-1", Profile: "million-v1", AcceptanceEligible: true, Status: "PASS", StartedAt: now.Add(-time.Hour), FinishedAt: now},
		Source:        Source{Repository: "inari-server", CommitSHA: "abc123", CleanTree: true, GoVersion: "go1.27.5", BaselineRelease: "4.4.0"},
		Environment:   Environment{OS: "linux", Architecture: "amd64", CPUs: 4, MemoryBytes: 8589934592, PostgresImage: "postgres:16-alpine", PostgresDigest: "sha256:abc", PostgresCPUs: "2", PostgresMemoryBytes: 3221225472, GOMAXPROCS: 2, GOMEMLIMITBytes: 1610612736, WatchdogWork: "179m", WatchdogKillAfter: "60s"},
		Dataset:       Dataset{Profile: "million-v1", ShapeHash: "shape", ManifestHash: "manifest", Seed: "4d335731", AsOf: now, AuditFirstFacts: 1000000, NarrowFacts: 100000, CuratedReads: CuratedReadSchedule(), LoginCurrent: 40000, LoginPrevious: 10000, NegativeControls: NegativeControlSchedule(), DuplicateAttempts: 70000, LateFacts: 30000, ArrivingFacts: 20000, UnknownAttribution: 10000, Organizations: 100, Actors: 10000, Clusters: 200, Counts: map[string]int64{"instanceUsers": 10000, "archiveDuplicateSourceRows": 50000, "explicitOutboxReplayRows": 20000}},
		Phases:        phases,
		Checks:        []Check{{ID: "16-instance-distinct", Status: "PASS", Expected: "10000", Actual: "10000", Phase: "backfill"}},
		Latency:       []Latency{{Operation: "organization", Scope: "organization", Window: "24h", Warmup: 20, Samples: 200, P95MS: 1, P99MS: 2, BudgetP95MS: 250, BudgetP99MS: 500, Status: "PASS"}},
		Resources:     Resources{GoPeakRSSBytes: 1, PostgresSampledPeak: 1, PostgresMemoryLimit: 3221225472, DatabaseMaxBytes: 1, StorageCheckpoints: []StorageCheckpoint{{ID: "initial", DatabaseBytes: 1, TableBytes: map[string]int64{}, RowCounts: map[string]int64{}}}},
		Cleanup:       Cleanup{RetentionStatus: "PASS", ContainerStatus: "PASS", ResidualContainers: 0, RICEHashBefore: "same", RICEHashAfter: "same", BoundaryRowsRetained: 5000, DailyBoundaryRetained: 403},
		Limitations:   []string{"offline only", "live/production/HA/DR/RTO NOT_RUN"},
		Artifacts:     artifacts,
	}
}

func TestEvidenceValidationEnforcesScaleAndCleanupSemantics(t *testing.T) {
	valid := validEvidence()
	if err := ValidateEvidence(valid); err != nil {
		t.Fatalf("valid evidence rejected: %v", err)
	}
	invalid := valid
	invalid.Dataset.AuditFirstFacts = 999999
	if err := ValidateEvidence(invalid); err == nil || !strings.Contains(err.Error(), "1,000,000") {
		t.Fatalf("under-scale PASS error = %v, want explicit 1,000,000-fact rejection", err)
	}
	invalid = valid
	invalid.Cleanup.RICEHashAfter = "different"
	if err := ValidateEvidence(invalid); err == nil || !strings.Contains(err.Error(), "RICE") {
		t.Fatalf("changed Reach evidence error = %v, want RICE immutability rejection", err)
	}
	invalid = valid
	invalid.Run.AcceptanceEligible = false
	if err := ValidateEvidence(invalid); err == nil {
		t.Fatal("million-v1 PASS accepted with acceptance_eligible=false")
	}
	invalid = validEvidence()
	invalid.Environment.WatchdogWork = "180m"
	if err := ValidateEvidence(invalid); err == nil || !strings.Contains(err.Error(), "default 179m/60s watchdog") {
		t.Fatalf("over-cap million watchdog error = %v", err)
	}
	invalid = validEvidence()
	invalid.Artifacts = invalid.Artifacts[:len(invalid.Artifacts)-1]
	if err := ValidateEvidence(invalid); err == nil || !strings.Contains(err.Error(), "supporting artifacts") {
		t.Fatalf("missing artifact error = %v", err)
	}
}

func TestJSONValidationRejectsUnknownAndPrivacyFields(t *testing.T) {
	encoded, err := json.Marshal(validEvidence())
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(encoded, &document); err != nil {
		t.Fatal(err)
	}
	document["actorSubject"] = "user-a"
	encoded, _ = json.Marshal(document)
	if err := ValidateJSON(encoded); err == nil {
		t.Fatal("actorSubject was accepted in evidence")
	}
}

func TestEvidenceValidationRequiresCompleteMeasuredPhaseCatalog(t *testing.T) {
	valid := validEvidence()
	missing := valid
	missing.Phases = append([]Phase(nil), valid.Phases[:len(valid.Phases)-1]...)
	if err := ValidateEvidence(missing); err == nil || !strings.Contains(err.Error(), "required phase") {
		t.Fatalf("missing phase error = %v", err)
	}
	unmeasured := validEvidence()
	unmeasured.Phases[0].MetricsRecorded = false
	if err := ValidateEvidence(unmeasured); err == nil || !strings.Contains(err.Error(), "recorded metrics") {
		t.Fatalf("unmeasured phase error = %v", err)
	}
	notRun := validEvidence()
	notRun.Run.Status = "INCOMPLETE"
	notRun.Phases[3].Status = "NOT_RUN"
	notRun.Phases[3].Bounds = ""
	notRun.Phases[3].MetricsRecorded = false
	if err := ValidateEvidence(notRun); err != nil {
		t.Fatalf("INCOMPLETE evidence with NOT_RUN phase rejected: %v", err)
	}
	notRun.Run.Status = "PASS"
	if err := ValidateEvidence(notRun); err == nil {
		t.Fatal("PASS accepted with a NOT_RUN required phase")
	}
}

func TestSmokeEvidenceUsesActualCuratedReadSchedule(t *testing.T) {
	evidence := validEvidence()
	evidence.Run.Profile = "smoke-v1"
	evidence.Run.AcceptanceEligible = false
	evidence.Dataset.Profile = "smoke-v1"
	evidence.Dataset.AuditFirstFacts = 10000
	evidence.Dataset.NarrowFacts = 1000
	evidence.Dataset.CuratedReads = CuratedReadProfileSchedule("smoke-v1")
	evidence.Dataset.LoginCurrent = 400
	evidence.Dataset.LoginPrevious = 100
	evidence.Dataset.DuplicateAttempts = 700
	evidence.Dataset.Counts["archiveDuplicateSourceRows"] = 500
	evidence.Dataset.Counts["explicitOutboxReplayRows"] = 200
	evidence.Cleanup.BoundaryRowsRetained = 50
	evidence.Environment.WatchdogWork = "45s"
	evidence.Environment.WatchdogKillAfter = "30s"
	if err := ValidateEvidence(evidence); err != nil {
		t.Fatalf("valid smoke evidence rejected: %v", err)
	}
	current, previous, total := 0, 0, 0
	for _, read := range evidence.Dataset.CuratedReads {
		current += read.Current
		previous += read.Previous
		total += read.Current + read.Previous
	}
	if current != 400 || previous != 100 || total != 500 {
		t.Fatalf("smoke reads current/previous/total = %d/%d/%d", current, previous, total)
	}
	evidence.Dataset.CuratedReads = CuratedReadSchedule()
	if err := ValidateEvidence(evidence); err == nil {
		t.Fatal("smoke accepted million-v1 curated-read counts")
	}
}

func TestLatencySummaryDoesNotReorderInput(t *testing.T) {
	samples := []float64{9, 1, 5, 3, 7, 2, 8, 4, 6, 10}
	original := append([]float64(nil), samples...)
	got := SummarizeLatency("organization", "organization", "24h", samples, 2, 250, 500)
	if !reflect.DeepEqual(samples, original) {
		t.Fatalf("input reordered: %v", samples)
	}
	if got.Samples != 10 || got.MinMS != 1 || got.MaxMS != 10 || got.P50MS != 5.5 || got.P95MS != 10 || got.P99MS != 10 {
		t.Errorf("summary = %+v", got)
	}
	if got.Status != "PASS" {
		t.Errorf("status = %q, want PASS", got.Status)
	}
}
