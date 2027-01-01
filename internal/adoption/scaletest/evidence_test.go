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
	return Evidence{
		SchemaVersion: "adoption-scale-evidence/v1",
		Run:           Run{ID: "run-1", Profile: "million-v1", AcceptanceEligible: true, Status: "PASS", StartedAt: now.Add(-time.Hour), FinishedAt: now},
		Source:        Source{Repository: "inari-server", CommitSHA: "abc123", CleanTree: true, GoVersion: "go1.27.5", BaselineRelease: "4.4.0"},
		Environment:   Environment{OS: "linux", Architecture: "amd64", CPUs: 4, MemoryBytes: 8589934592, PostgresImage: "postgres:16-alpine", PostgresDigest: "sha256:abc", PostgresCPUs: "2", PostgresMemoryBytes: 3221225472, GOMAXPROCS: 2, GOMEMLIMITBytes: 1610612736},
		Dataset:       Dataset{Profile: "million-v1", ShapeHash: "shape", ManifestHash: "manifest", Seed: "4d335731", AsOf: now, AuditFirstFacts: 1000000, NarrowFacts: 100000, CuratedReads: CuratedReadSchedule(), LoginCurrent: 40000, LoginPrevious: 10000, NegativeControls: NegativeControlSchedule(), DuplicateAttempts: 70000, LateFacts: 30000, ArrivingFacts: 20000, UnknownAttribution: 10000, Organizations: 100, Actors: 10000, Clusters: 200, Counts: map[string]int64{"instanceUsers": 10000}},
		Phases:        []Phase{{ID: "backfill", Status: "PASS", StartedAt: now.Add(-time.Hour), FinishedAt: now, DurationMS: 1, Batches: 2000, MaxBatches: 2500}},
		Checks:        []Check{{ID: "16-instance-distinct", Status: "PASS", Expected: "10000", Actual: "10000", Phase: "backfill"}},
		Latency:       []Latency{{Operation: "organization", Scope: "organization", Window: "24h", Warmup: 20, Samples: 200, P95MS: 1, P99MS: 2, BudgetP95MS: 250, BudgetP99MS: 500, Status: "PASS"}},
		Resources:     Resources{GoPeakRSSBytes: 1, PostgresSampledPeak: 1, PostgresMemoryLimit: 3221225472, DatabaseMaxBytes: 1, StorageCheckpoints: []StorageCheckpoint{{ID: "initial", DatabaseBytes: 1, TableBytes: map[string]int64{}, RowCounts: map[string]int64{}}}},
		Cleanup:       Cleanup{RetentionStatus: "PASS", ContainerStatus: "PASS", ResidualContainers: 0, RICEHashBefore: "same", RICEHashAfter: "same"},
		Limitations:   []string{"offline only", "live/production/HA/DR/RTO NOT_RUN"},
		Artifacts:     []Artifact{{Path: "run.json", MediaType: "application/json", Bytes: 1, SHA256: "abc"}},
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
