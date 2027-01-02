package scaletest

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed adoption-scale-evidence-v1.schema.json
var evidenceSchema []byte

type Evidence struct {
	SchemaVersion string      `json:"schemaVersion"`
	Run           Run         `json:"run"`
	Source        Source      `json:"source"`
	Environment   Environment `json:"environment"`
	Dataset       Dataset     `json:"dataset"`
	Phases        []Phase     `json:"phases"`
	Checks        []Check     `json:"checks"`
	Latency       []Latency   `json:"latency"`
	Resources     Resources   `json:"resources"`
	Cleanup       Cleanup     `json:"cleanup"`
	Limitations   []string    `json:"limitations"`
	Artifacts     []Artifact  `json:"artifacts"`
}

type Run struct {
	ID                 string    `json:"id"`
	Profile            string    `json:"profile"`
	AcceptanceEligible bool      `json:"acceptanceEligible"`
	Status             string    `json:"status"`
	StartedAt          time.Time `json:"startedAt"`
	FinishedAt         time.Time `json:"finishedAt"`
	FailedPhase        string    `json:"failedPhase,omitempty"`
}

type Source struct {
	Repository      string `json:"repository"`
	CommitSHA       string `json:"commitSha"`
	CleanTree       bool   `json:"cleanTree"`
	GoVersion       string `json:"goVersion"`
	BaselineRelease string `json:"baselineRelease"`
}

type Environment struct {
	OS                   string `json:"os"`
	Kernel               string `json:"kernel"`
	Architecture         string `json:"architecture"`
	CPUs                 int    `json:"cpus"`
	MemoryBytes          int64  `json:"memoryBytes"`
	Storage              string `json:"storage"`
	DockerVersion        string `json:"dockerVersion"`
	PostgresImage        string `json:"postgresImage"`
	PostgresDigest       string `json:"postgresDigest"`
	PostgresCPUs         string `json:"postgresCpus"`
	PostgresMemoryBytes  int64  `json:"postgresMemoryBytes"`
	GOMAXPROCS           int    `json:"gomaxprocs"`
	GOMEMLIMITBytes      int64  `json:"gomemlimitBytes"`
	DependencyCacheState string `json:"dependencyCacheState"`
	WorkloadIsolation    string `json:"workloadIsolation"`
	WatchdogWork         string `json:"watchdogWork"`
	WatchdogKillAfter    string `json:"watchdogKillAfter"`
}

type Dataset struct {
	Profile             string                      `json:"profile"`
	ShapeHash           string                      `json:"shapeHash"`
	ManifestHash        string                      `json:"manifestHash"`
	Seed                string                      `json:"seed"`
	AsOf                time.Time                   `json:"asOf"`
	AuditFirstFacts     int64                       `json:"auditFirstFacts"`
	NarrowFacts         int64                       `json:"narrowFacts"`
	CuratedReads        []ReadAllocation            `json:"curatedReads"`
	LoginCurrent        int                         `json:"loginCurrent"`
	LoginPrevious       int                         `json:"loginPrevious"`
	NegativeControls    []NegativeControlAllocation `json:"negativeControls"`
	DuplicateAttempts   int64                       `json:"duplicateAttempts"`
	LateFacts           int64                       `json:"lateFacts"`
	ArrivingFacts       int64                       `json:"arrivingFacts"`
	UnknownAttribution  int64                       `json:"unknownAttribution"`
	Organizations       int                         `json:"organizations"`
	Actors              int                         `json:"actors"`
	Clusters            int                         `json:"clusters"`
	Counts              map[string]int64            `json:"counts"`
	UnknownEvidenceHash string                      `json:"unknownEvidenceHash,omitempty"`
	CleanRICEAsOf       time.Time                   `json:"cleanRiceAsOf,omitempty"`
}

type Phase struct {
	ID              string    `json:"id"`
	Status          string    `json:"status"`
	StartedAt       time.Time `json:"startedAt"`
	FinishedAt      time.Time `json:"finishedAt"`
	DurationMS      int64     `json:"durationMs"`
	Bounds          string    `json:"bounds"`
	MetricsRecorded bool      `json:"metricsRecorded"`
	Batches         int       `json:"batches"`
	MaxBatches      int       `json:"maxBatches"`
	InputRows       int64     `json:"inputRows"`
	OutputRows      int64     `json:"outputRows"`
	DuplicateRows   int64     `json:"duplicateRows"`
	ErrorCode       string    `json:"errorCode,omitempty"`
}

const FinalizationPhaseID = "evidence-finalization-and-teardown"

var requiredPhaseIDs = []string{
	"preflight-disposable-database",
	"seed-current-state",
	"seed-initial-sources",
	"seed-narrow-and-negative-controls",
	"bounded-initial-backfill",
	"previous-and-current-publication",
	"clean-correctness",
	"fixed-read-latency",
	"freshness-stale-fault",
	"late-and-duplicate-repair",
	"bounded-outbox-duplicate-replay",
	"ten-incremental-passes",
	"unknown-attribution",
	"read-only-verification",
	"clean-rice-checkpoint",
	"rice-create",
	"rice-stale-and-evaluator-failures",
	"rice-finalize",
	"rice-fixed-read-latency",
	"retention-and-rice-survival",
	FinalizationPhaseID,
}

// NewPhaseCatalog initializes every required phase as NOT_RUN. Attempted phases
// replace their entries through PutPhase, preserving a complete audit trail.
func NewPhaseCatalog(at time.Time) []Phase {
	phases := make([]Phase, 0, len(requiredPhaseIDs))
	for _, id := range requiredPhaseIDs {
		phases = append(phases, Phase{ID: id, Status: "NOT_RUN", StartedAt: at, FinishedAt: at})
	}
	return phases
}

// PutPhase inserts or replaces one phase while retaining required catalog order.
func PutPhase(evidence *Evidence, phase Phase) {
	for index := range evidence.Phases {
		if evidence.Phases[index].ID == phase.ID {
			evidence.Phases[index] = phase
			return
		}
	}
	evidence.Phases = append(evidence.Phases, phase)
}

type Check struct {
	ID       string `json:"id"`
	Status   string `json:"status"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
	Reason   string `json:"reason,omitempty"`
	Phase    string `json:"phase"`
}

type Latency struct {
	Operation   string  `json:"operation"`
	Scope       string  `json:"scope"`
	Window      string  `json:"window"`
	Warmup      int     `json:"warmup"`
	Samples     int     `json:"samples"`
	MinMS       float64 `json:"minMs"`
	MeanMS      float64 `json:"meanMs"`
	P50MS       float64 `json:"p50Ms"`
	P95MS       float64 `json:"p95Ms"`
	P99MS       float64 `json:"p99Ms"`
	MaxMS       float64 `json:"maxMs"`
	BudgetP95MS float64 `json:"budgetP95Ms"`
	BudgetP99MS float64 `json:"budgetP99Ms"`
	Status      string  `json:"status"`
}

type Resources struct {
	GoPeakRSSBytes         int64               `json:"goPeakRssBytes"`
	PostgresSampledPeak    int64               `json:"postgresSampledPeakBytes"`
	PostgresMemoryLimit    int64               `json:"postgresMemoryLimitBytes"`
	PostgresOOMKilled      bool                `json:"postgresOomKilled"`
	PostgresRestarts       int                 `json:"postgresRestarts"`
	DatabaseMaxBytes       int64               `json:"databaseMaxBytes"`
	StorageCheckpoints     []StorageCheckpoint `json:"storageCheckpoints"`
	DockerStatsSampleCount int                 `json:"dockerStatsSampleCount"`
}

type StorageCheckpoint struct {
	ID            string           `json:"id"`
	DatabaseBytes int64            `json:"databaseBytes"`
	WALBytes      int64            `json:"walBytes"`
	TableBytes    map[string]int64 `json:"tableBytes"`
	RowCounts     map[string]int64 `json:"rowCounts"`
}

type Cleanup struct {
	RetentionStatus       string `json:"retentionStatus"`
	RetentionDurationMS   int64  `json:"retentionDurationMs"`
	RetentionBatches      int    `json:"retentionBatches"`
	ExpiredRemaining      int64  `json:"expiredRemaining"`
	RICEHashBefore        string `json:"riceHashBefore"`
	RICEHashAfter         string `json:"riceHashAfter"`
	ContainerStatus       string `json:"containerStatus"`
	ContainerDurationMS   int64  `json:"containerDurationMs"`
	ResidualContainers    int    `json:"residualContainers"`
	BoundaryRowsRetained  int64  `json:"boundaryRowsRetained"`
	DailyBoundaryRetained int64  `json:"dailyBoundaryRetained"`
}

type Artifact struct {
	Path      string `json:"path"`
	MediaType string `json:"mediaType"`
	Bytes     int64  `json:"bytes"`
	SHA256    string `json:"sha256"`
}

var (
	schemaOnce sync.Once
	schema     *jsonschema.Schema
	schemaErr  error
)

func compiledSchema() (*jsonschema.Schema, error) {
	schemaOnce.Do(func() {
		document, err := jsonschema.UnmarshalJSON(bytes.NewReader(evidenceSchema))
		if err != nil {
			schemaErr = fmt.Errorf("scaletest: decode evidence schema: %w", err)
			return
		}
		compiler := jsonschema.NewCompiler()
		if err := compiler.AddResource("adoption-scale-evidence-v1.schema.json", document); err != nil {
			schemaErr = fmt.Errorf("scaletest: load evidence schema: %w", err)
			return
		}
		schema, schemaErr = compiler.Compile("adoption-scale-evidence-v1.schema.json")
		if schemaErr != nil {
			schemaErr = fmt.Errorf("scaletest: compile evidence schema: %w", schemaErr)
		}
	})
	return schema, schemaErr
}

// ValidateEvidence validates both the JSON schema and scale-specific semantics.
func ValidateEvidence(evidence Evidence) error {
	encoded, err := json.Marshal(evidence)
	if err != nil {
		return fmt.Errorf("scaletest: encode evidence: %w", err)
	}
	return ValidateJSON(encoded)
}

// ValidateJSON validates an encoded evidence document.
func ValidateJSON(encoded []byte) error {
	validator, err := compiledSchema()
	if err != nil {
		return err
	}
	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(encoded))
	if err != nil {
		return fmt.Errorf("scaletest: decode evidence JSON: %w", err)
	}
	if err := validator.Validate(document); err != nil {
		return fmt.Errorf("scaletest: evidence schema validation: %w", err)
	}
	if err := rejectPrivateFields(document, "$"); err != nil {
		return err
	}
	var evidence Evidence
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&evidence); err != nil {
		return fmt.Errorf("scaletest: decode typed evidence: %w", err)
	}
	return validateEvidenceSemantics(evidence)
}

func rejectPrivateFields(value any, path string) error {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			normalized := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(key, "_", ""), "-", ""))
			switch normalized {
			case "actorsubject", "userid", "useremail", "email", "activitytimeline", "usertimeline", "auditpayload", "password", "databaseurl", "dsn":
				return fmt.Errorf("scaletest: forbidden evidence field %s/%s", path, key)
			}
			if err := rejectPrivateFields(child, path+"/"+key); err != nil {
				return err
			}
		}
	case []any:
		for i, child := range typed {
			if err := rejectPrivateFields(child, fmt.Sprintf("%s/%d", path, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func validatePhaseCatalog(evidence Evidence) error {
	byID := make(map[string]Phase, len(evidence.Phases))
	for _, phase := range evidence.Phases {
		if _, exists := byID[phase.ID]; exists {
			return fmt.Errorf("scaletest: duplicate phase %q", phase.ID)
		}
		byID[phase.ID] = phase
		if phase.Status != "NOT_RUN" {
			if phase.Bounds == "" || !phase.MetricsRecorded {
				return fmt.Errorf("scaletest: attempted phase %q lacks bounds or recorded metrics", phase.ID)
			}
			if phase.FinishedAt.Before(phase.StartedAt) || phase.DurationMS < 0 {
				return fmt.Errorf("scaletest: phase %q has invalid timing", phase.ID)
			}
		}
		if phase.Batches < 0 || phase.MaxBatches < 0 || phase.InputRows < 0 || phase.OutputRows < 0 || phase.DuplicateRows < 0 {
			return fmt.Errorf("scaletest: phase %q has negative metrics", phase.ID)
		}
	}
	for _, id := range requiredPhaseIDs {
		if _, present := byID[id]; !present {
			return fmt.Errorf("scaletest: required phase %q is absent", id)
		}
	}
	if evidence.Run.Status == "PASS" {
		for _, id := range requiredPhaseIDs {
			if byID[id].Status != "PASS" {
				return fmt.Errorf("scaletest: PASS requires phase %q to pass, got %s", id, byID[id].Status)
			}
		}
	}
	return nil
}

func validateEvidenceSemantics(evidence Evidence) error {
	if evidence.SchemaVersion != "adoption-scale-evidence/v1" {
		return fmt.Errorf("scaletest: unsupported schema version %q", evidence.SchemaVersion)
	}
	if err := validatePhaseCatalog(evidence); err != nil {
		return err
	}
	if evidence.Run.Profile != evidence.Dataset.Profile {
		return fmt.Errorf("scaletest: run/dataset profiles differ")
	}
	if evidence.Run.Profile == "million-v1" && evidence.Run.Status == "PASS" {
		if !evidence.Run.AcceptanceEligible {
			return fmt.Errorf("scaletest: million-v1 PASS requires acceptance_eligible=true")
		}
		if evidence.Dataset.AuditFirstFacts < 1000000 {
			return fmt.Errorf("scaletest: million-v1 PASS requires at least 1,000,000 audit-first facts, got %d", evidence.Dataset.AuditFirstFacts)
		}
		if evidence.Cleanup.RetentionStatus != "PASS" || evidence.Cleanup.ContainerStatus != "PASS" || evidence.Cleanup.ResidualContainers != 0 {
			return fmt.Errorf("scaletest: million-v1 PASS requires complete retention and container cleanup")
		}
		if evidence.Environment.WatchdogWork != "179m" || evidence.Environment.WatchdogKillAfter != "60s" {
			return fmt.Errorf("scaletest: million-v1 PASS requires the default 179m/60s watchdog")
		}
	}
	if evidence.Run.Status == "PASS" && (evidence.Environment.WatchdogWork == "" || evidence.Environment.WatchdogKillAfter == "") {
		return fmt.Errorf("scaletest: PASS requires effective watchdog settings")
	}
	if evidence.Run.Profile == "smoke-v1" && evidence.Run.AcceptanceEligible {
		return fmt.Errorf("scaletest: smoke-v1 can never be acceptance eligible")
	}
	if evidence.Run.Status == "PASS" && evidence.Cleanup.RICEHashBefore != evidence.Cleanup.RICEHashAfter {
		return fmt.Errorf("scaletest: RICE snapshot/history hashes changed across retention")
	}
	if evidence.Run.Status == "PASS" && (evidence.Cleanup.RICEHashBefore == "" || evidence.Cleanup.RICEHashAfter == "") {
		return fmt.Errorf("scaletest: PASS requires RICE before/after hashes")
	}
	divisor := 1
	wantCurrent, wantPrevious, wantTotal := 40000, 10000, 50000
	wantLoginCurrent, wantLoginPrevious := 40000, 10000
	if evidence.Run.Profile == "smoke-v1" {
		divisor = 100
		wantCurrent, wantPrevious, wantTotal = 400, 100, 500
		wantLoginCurrent, wantLoginPrevious = 400, 100
	}
	if len(evidence.Dataset.CuratedReads) != 6 {
		return fmt.Errorf("scaletest: %s curated-read schedule requires six operations", evidence.Run.Profile)
	}
	current, previous, total := 0, 0, 0
	for index, operation := range evidence.Dataset.CuratedReads {
		expected := CuratedReadSchedule()[index]
		if operation.Operation != expected.Operation || operation.Current != expected.Current/divisor ||
			operation.Previous != expected.Previous/divisor || operation.DistinctActors != expected.DistinctActors/divisor {
			return fmt.Errorf("scaletest: curated-read operation %d does not match the %s schedule", index, evidence.Run.Profile)
		}
		current += operation.Current
		previous += operation.Previous
		total += operation.Current + operation.Previous
	}
	if len(evidence.Dataset.CuratedReads) != 6 || current != wantCurrent || previous != wantPrevious || total != wantTotal {
		return fmt.Errorf("scaletest: %s curated-read schedule is incomplete", evidence.Run.Profile)
	}
	if evidence.Dataset.LoginCurrent != wantLoginCurrent || evidence.Dataset.LoginPrevious != wantLoginPrevious {
		return fmt.Errorf("scaletest: %s login allocation is incorrect", evidence.Run.Profile)
	}
	if evidence.Run.Status == "PASS" && (evidence.Cleanup.DailyBoundaryRetained <= 0 || evidence.Cleanup.BoundaryRowsRetained <= 0) {
		return fmt.Errorf("scaletest: PASS requires retained detail and daily boundary evidence")
	}
	if evidence.Run.Status == "PASS" {
		measuredDuplicates := evidence.Dataset.Counts["archiveDuplicateSourceRows"] + evidence.Dataset.Counts["explicitOutboxReplayRows"]
		if evidence.Dataset.DuplicateAttempts != measuredDuplicates {
			return fmt.Errorf("scaletest: duplicate attempts declaration %d differs from measured total %d", evidence.Dataset.DuplicateAttempts, measuredDuplicates)
		}
	}
	if evidence.Run.Status == "PASS" {
		if len(evidence.Artifacts) != len(requiredSupportingArtifacts) {
			return fmt.Errorf("scaletest: PASS requires %d supporting artifacts, got %d", len(requiredSupportingArtifacts), len(evidence.Artifacts))
		}
		seen := map[string]bool{}
		for _, artifact := range evidence.Artifacts {
			if seen[artifact.Path] || len(artifact.SHA256) != 64 || artifact.Bytes < 0 {
				return fmt.Errorf("scaletest: invalid or duplicate artifact %q", artifact.Path)
			}
			seen[artifact.Path] = true
		}
		for _, name := range requiredSupportingArtifacts {
			if !seen[name] {
				return fmt.Errorf("scaletest: PASS lacks artifact %s", name)
			}
		}
	}
	return nil
}

// WriteEvidence atomically writes a validated evidence document.
func WriteEvidence(path string, evidence Evidence) error {
	if err := ValidateEvidence(evidence); err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(evidence, "", "  ")
	if err != nil {
		return fmt.Errorf("scaletest: encode evidence: %w", err)
	}
	encoded = append(encoded, '\n')
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o750); err != nil {
		return fmt.Errorf("scaletest: create evidence directory: %w", err)
	}
	temporary, err := os.CreateTemp(directory, ".evidence-*")
	if err != nil {
		return fmt.Errorf("scaletest: create temporary evidence: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(encoded); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("scaletest: write evidence: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("scaletest: sync evidence: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("scaletest: close evidence: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("scaletest: publish evidence: %w", err)
	}
	return nil
}

// SummarizeLatency computes aggregate latency statistics in milliseconds.
func SummarizeLatency(operation, scope, window string, samples []float64, warmup int, budgetP95, budgetP99 float64) Latency {
	result := Latency{Operation: operation, Scope: scope, Window: window, Warmup: warmup, Samples: len(samples),
		BudgetP95MS: budgetP95, BudgetP99MS: budgetP99, Status: "NOT_RUN"}
	if len(samples) == 0 {
		return result
	}
	ordered := append([]float64(nil), samples...)
	sort.Float64s(ordered)
	result.MinMS = ordered[0]
	result.MaxMS = ordered[len(ordered)-1]
	for _, sample := range ordered {
		result.MeanMS += sample
	}
	result.MeanMS /= float64(len(ordered))
	result.P50MS = percentileLinear(ordered, 0.50)
	result.P95MS = percentileNearestRank(ordered, 0.95)
	result.P99MS = percentileNearestRank(ordered, 0.99)
	result.Status = "PASS"
	if result.P95MS > budgetP95 || result.P99MS > budgetP99 {
		result.Status = "FAIL"
	}
	return result
}

func percentileLinear(ordered []float64, percentile float64) float64 {
	position := percentile * float64(len(ordered)-1)
	lower := int(math.Floor(position))
	upper := int(math.Ceil(position))
	if lower == upper {
		return ordered[lower]
	}
	fraction := position - float64(lower)
	return ordered[lower] + fraction*(ordered[upper]-ordered[lower])
}

func percentileNearestRank(ordered []float64, percentile float64) float64 {
	rank := int(math.Ceil(percentile * float64(len(ordered))))
	if rank < 1 {
		rank = 1
	}
	if rank > len(ordered) {
		rank = len(ordered)
	}
	return ordered[rank-1]
}
