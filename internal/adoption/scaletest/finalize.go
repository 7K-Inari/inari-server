package scaletest

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	cleanupSchemaVersion = "adoption-scale-cleanup/v1"
	statsSchemaVersion   = "adoption-scale-docker-stats/v1"
)

type RunnerCleanup struct {
	SchemaVersion             string `json:"schemaVersion"`
	RunID                     string `json:"runId"`
	Profile                   string `json:"profile"`
	Status                    string `json:"status"`
	DurationMS                int64  `json:"durationMs"`
	Residual                  int    `json:"residual"`
	OOMKilled                 bool   `json:"oomKilled"`
	Restarts                  int    `json:"restarts"`
	DockerVersion             string `json:"dockerVersion"`
	PostgresImage             string `json:"postgresImage"`
	PostgresDigest            string `json:"postgresDigest"`
	PostgresCPUs              string `json:"postgresCpus"`
	PostgresMemory            int64  `json:"postgresMemoryBytes"`
	Kernel                    string `json:"kernel"`
	Storage                   string `json:"storage"`
	HostMemoryBytes           int64  `json:"hostMemoryBytes"`
	ConcurrentScaleContainers int    `json:"concurrentScaleContainers"`
	WatchdogWork              string `json:"watchdogWork"`
	WatchdogKillAfter         string `json:"watchdogKillAfter"`
}

// FinalizeEvidence binds runner-owned measurements to the current run, applies
// resource and cleanup budgets, and writes a complete verified artifact index.
func FinalizeEvidence(evidencePath, cleanupPath, statsPath string) error {
	if filepath.Base(evidencePath) != "run.json" || filepath.Base(cleanupPath) != "cleanup.json" || filepath.Base(statsPath) != "docker-stats.jsonl" {
		return fmt.Errorf("scaletest: unexpected finalization artifact names")
	}
	evidence, err := ReadEvidence(evidencePath)
	if err != nil {
		return err
	}
	cleanup, err := readRunnerCleanup(cleanupPath)
	if err != nil {
		return err
	}
	if cleanup.RunID != evidence.Run.ID || cleanup.Profile != evidence.Run.Profile {
		return fmt.Errorf("scaletest: cleanup run/profile %s/%s does not match evidence %s/%s", cleanup.RunID, cleanup.Profile, evidence.Run.ID, evidence.Run.Profile)
	}
	peak, samples, err := dockerStatsPeak(statsPath, evidence.Run.ID, evidence.Run.Profile)
	if err != nil {
		return err
	}
	evidence.Environment.DockerVersion = cleanup.DockerVersion
	evidence.Environment.PostgresImage = cleanup.PostgresImage
	evidence.Environment.PostgresDigest = cleanup.PostgresDigest
	evidence.Environment.PostgresCPUs = cleanup.PostgresCPUs
	evidence.Environment.PostgresMemoryBytes = cleanup.PostgresMemory
	evidence.Environment.Kernel = cleanup.Kernel
	evidence.Environment.Storage = cleanup.Storage
	evidence.Environment.MemoryBytes = cleanup.HostMemoryBytes
	evidence.Environment.WorkloadIsolation = "no other running adoption-scale containers at preflight"
	if cleanup.ConcurrentScaleContainers > 0 {
		evidence.Environment.WorkloadIsolation = fmt.Sprintf("%d pre-existing running adoption-scale containers; concurrent workload, smoke mechanics only", cleanup.ConcurrentScaleContainers)
	}
	evidence.Environment.WatchdogWork = cleanup.WatchdogWork
	evidence.Environment.WatchdogKillAfter = cleanup.WatchdogKillAfter
	evidence.Resources.PostgresSampledPeak = peak
	evidence.Resources.PostgresMemoryLimit = cleanup.PostgresMemory
	evidence.Resources.PostgresOOMKilled = cleanup.OOMKilled
	evidence.Resources.PostgresRestarts = cleanup.Restarts
	evidence.Resources.DockerStatsSampleCount = samples
	evidence.Cleanup.ContainerStatus = cleanup.Status
	evidence.Cleanup.ContainerDurationMS = cleanup.DurationMS
	evidence.Cleanup.ResidualContainers = cleanup.Residual

	failures := []string{}
	if evidence.Run.Status == "FAIL" {
		failures = append(failures, "test phase "+evidence.Run.FailedPhase)
	}
	for _, phase := range evidence.Phases {
		if phase.ID != FinalizationPhaseID && phase.Status != "PASS" {
			failures = append(failures, "phase "+phase.ID+"="+phase.Status)
		}
	}
	for _, check := range evidence.Checks {
		if check.Status != "PASS" {
			failures = append(failures, "check "+check.ID+"="+check.Status)
		}
	}
	for _, latency := range evidence.Latency {
		if latency.Status != "PASS" {
			failures = append(failures, "latency "+latency.Operation)
		}
	}
	budget := func(id string, ok bool, expected, actual any) {
		status := "PASS"
		if !ok {
			status = "FAIL"
			failures = append(failures, id)
		}
		evidence.Checks = append(evidence.Checks, Check{ID: id, Status: status, Expected: fmt.Sprint(expected), Actual: fmt.Sprint(actual), Phase: "runner-cleanup"})
	}
	budget("resource-go-rss", evidence.Resources.GoPeakRSSBytes > 0 && evidence.Resources.GoPeakRSSBytes <= 2<<30, "<=2GiB", evidence.Resources.GoPeakRSSBytes)
	budget("resource-postgres-sampled-memory", samples > 0 && peak <= 2560<<20, "<=2.5GiB with samples", fmt.Sprintf("%d bytes/%d samples", peak, samples))
	budget("resource-combined-measured-memory", evidence.Resources.GoPeakRSSBytes+peak <= 4608<<20, "<=4.5GiB", evidence.Resources.GoPeakRSSBytes+peak)
	budget("resource-database-storage", evidence.Resources.DatabaseMaxBytes > 0 && evidence.Resources.DatabaseMaxBytes <= 8<<30, "<=8GiB", evidence.Resources.DatabaseMaxBytes)
	budget("resource-postgres-no-oom-restart", !cleanup.OOMKilled && cleanup.Restarts == 0, "no OOM/restart", fmt.Sprintf("oom=%t restarts=%d", cleanup.OOMKilled, cleanup.Restarts))
	budget("cleanup-retention-budget", evidence.Cleanup.RetentionStatus == "PASS" && evidence.Cleanup.RetentionDurationMS <= int64((5*time.Minute)/time.Millisecond), "<=5m", evidence.Cleanup.RetentionDurationMS)
	budget("cleanup-container-budget", cleanup.Status == "PASS" && cleanup.Residual == 0 && cleanup.DurationMS <= 60000, "<=60s and zero residual", fmt.Sprintf("%s/%d/%dms", cleanup.Status, cleanup.Residual, cleanup.DurationMS))
	budget("cleanup-rice-immutable", evidence.Cleanup.RICEHashBefore != "" && evidence.Cleanup.RICEHashBefore == evidence.Cleanup.RICEHashAfter, "identical hashes", evidence.Cleanup.RICEHashBefore+" / "+evidence.Cleanup.RICEHashAfter)
	if evidence.Run.Profile == "million-v1" {
		budget("source-clean-committed-head", evidence.Source.CleanTree && evidence.Source.CommitSHA != "", "clean committed source", fmt.Sprintf("clean=%t commit=%s", evidence.Source.CleanTree, evidence.Source.CommitSHA))
		budget("environment-no-concurrent-scale-workload", cleanup.ConcurrentScaleContainers == 0, "zero other running scale containers", cleanup.ConcurrentScaleContainers)
	}

	directory := filepath.Dir(evidencePath)
	if err := writeStorageCheckpoints(directory, evidence.Resources.StorageCheckpoints); err != nil {
		return failFinalization(evidencePath, &evidence, err)
	}
	artifacts, err := hashSupportingArtifacts(directory)
	if err != nil {
		return failFinalization(evidencePath, &evidence, err)
	}
	evidence.Artifacts = artifacts

	finished := time.Now().UTC()
	finalStatus := "PASS"
	if cleanup.Status != "PASS" || cleanup.Residual != 0 || cleanup.DurationMS > 60000 {
		finalStatus = "FAIL"
		failures = append(failures, "evidence finalization/teardown")
	}
	PutPhase(&evidence, Phase{ID: FinalizationPhaseID, Status: finalStatus, StartedAt: finished.Add(-time.Duration(cleanup.DurationMS) * time.Millisecond),
		FinishedAt: finished, DurationMS: cleanup.DurationMS, Bounds: "runId=" + evidence.Run.ID + ";profile=" + evidence.Run.Profile + ";artifact-schema=v1",
		MetricsRecorded: true, InputRows: int64(len(requiredSupportingArtifacts)), OutputRows: int64(len(requiredSupportingArtifacts) + 2)})
	if len(failures) > 0 {
		evidence.Run.Status = "FAIL"
		if evidence.Run.FailedPhase == "" {
			evidence.Run.FailedPhase = failures[0]
		}
	} else {
		evidence.Run.Status = "PASS"
		evidence.Run.FailedPhase = ""
	}
	evidence.Run.FinishedAt = finished
	if err := WriteEvidence(evidencePath, evidence); err != nil {
		return err
	}
	if err := WriteAndValidateArtifactIndex(directory); err != nil {
		return failFinalization(evidencePath, &evidence, err)
	}
	return nil
}

func failFinalization(path string, evidence *Evidence, cause error) error {
	evidence.Run.Status = "FAIL"
	evidence.Run.FailedPhase = FinalizationPhaseID
	evidence.Run.FinishedAt = time.Now().UTC()
	PutPhase(evidence, Phase{ID: FinalizationPhaseID, Status: "FAIL", StartedAt: evidence.Run.FinishedAt, FinishedAt: evidence.Run.FinishedAt,
		Bounds: "runId=" + evidence.Run.ID + ";profile=" + evidence.Run.Profile, MetricsRecorded: true, ErrorCode: "artifact_finalization_failed"})
	if err := WriteEvidence(path, *evidence); err != nil {
		return fmt.Errorf("%w; additionally failed to write failure evidence: %v", cause, err)
	}
	return cause
}

func readRunnerCleanup(path string) (RunnerCleanup, error) {
	encoded, err := os.ReadFile(path)
	if err != nil {
		return RunnerCleanup{}, err
	}
	var cleanup RunnerCleanup
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cleanup); err != nil {
		return RunnerCleanup{}, err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return RunnerCleanup{}, fmt.Errorf("scaletest: trailing cleanup JSON content")
	}
	if cleanup.SchemaVersion != cleanupSchemaVersion || cleanup.RunID == "" || cleanup.Profile == "" {
		return RunnerCleanup{}, fmt.Errorf("scaletest: invalid cleanup schema or run binding")
	}
	return cleanup, nil
}

type statsHeader struct {
	SchemaVersion string `json:"schemaVersion"`
	RunID         string `json:"runId"`
	Profile       string `json:"profile"`
}

func dockerStatsPeak(path, runID, profile string) (peak int64, samples int, err error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer func() {
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
	}()
	scanner := bufio.NewScanner(file)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return 0, 0, err
		}
		return 0, 0, fmt.Errorf("scaletest: docker stats header is missing")
	}
	var header statsHeader
	if err := json.Unmarshal(scanner.Bytes(), &header); err != nil {
		return 0, 0, fmt.Errorf("scaletest: decode docker stats header: %w", err)
	}
	if header.SchemaVersion != statsSchemaVersion || header.RunID != runID || header.Profile != profile {
		return 0, 0, fmt.Errorf("scaletest: docker stats run/profile binding mismatch")
	}
	for scanner.Scan() {
		if len(bytes.TrimSpace(scanner.Bytes())) == 0 {
			continue
		}
		var row map[string]string
		if err := json.Unmarshal(scanner.Bytes(), &row); err != nil {
			return 0, 0, fmt.Errorf("scaletest: decode docker stats sample %d: %w", samples+1, err)
		}
		usage, present := row["MemUsage"]
		if !present {
			return 0, 0, fmt.Errorf("scaletest: docker stats sample %d lacks MemUsage", samples+1)
		}
		value, err := parseDockerBytes(strings.TrimSpace(strings.Split(usage, "/")[0]))
		if err != nil {
			return 0, 0, fmt.Errorf("scaletest: docker stats sample %d: %w", samples+1, err)
		}
		samples++
		if value > peak {
			peak = value
		}
	}
	return peak, samples, scanner.Err()
}

func parseDockerBytes(value string) (int64, error) {
	units := []struct {
		suffix     string
		multiplier float64
	}{{"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}, {"GB", 1e9}, {"MB", 1e6}, {"kB", 1e3}, {"B", 1}}
	for _, unit := range units {
		if strings.HasSuffix(value, unit.suffix) {
			number, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(value, unit.suffix)), 64)
			return int64(number * unit.multiplier), err
		}
	}
	return 0, fmt.Errorf("unknown Docker memory value %q", value)
}

var requiredSupportingArtifacts = []string{
	"adoption.log",
	"cleanup.json",
	"docker-stats.jsonl",
	"postgres-inspect.json",
	"postgres.log",
	"rice.log",
	"storage-checkpoints.json",
}

func hashSupportingArtifacts(directory string) ([]Artifact, error) {
	artifacts := make([]Artifact, 0, len(requiredSupportingArtifacts))
	for _, name := range requiredSupportingArtifacts {
		artifact, err := FileArtifact(filepath.Join(directory, name))
		if err != nil {
			return nil, fmt.Errorf("scaletest: hash required artifact %s: %w", name, err)
		}
		artifacts = append(artifacts, artifact)
	}
	return artifacts, nil
}

func writeStorageCheckpoints(directory string, checkpoints []StorageCheckpoint) error {
	encoded, err := json.MarshalIndent(checkpoints, "", "  ")
	if err != nil {
		return fmt.Errorf("scaletest: encode storage checkpoints: %w", err)
	}
	return writeFileAtomic(filepath.Join(directory, "storage-checkpoints.json"), append(encoded, '\n'), 0o600)
}

// WriteAndValidateArtifactIndex writes SHA256SUMS for run.json and every
// required supporting artifact, then independently recomputes every entry.
func WriteAndValidateArtifactIndex(directory string) error {
	names := append([]string{"run.json"}, requiredSupportingArtifacts...)
	lines := make([]string, 0, len(names))
	for _, name := range names {
		artifact, err := FileArtifact(filepath.Join(directory, name))
		if err != nil {
			return fmt.Errorf("scaletest: hash artifact index %s: %w", name, err)
		}
		lines = append(lines, artifact.SHA256+"  "+name)
	}
	encoded := []byte(strings.Join(lines, "\n") + "\n")
	if err := writeFileAtomic(filepath.Join(directory, "SHA256SUMS"), encoded, 0o600); err != nil {
		return err
	}
	return ValidateArtifactIndex(directory)
}

// ValidateArtifactIndex fails closed for missing, additional, malformed, or
// mismatched entries in the required run.json/supporting-artifact catalog.
func ValidateArtifactIndex(directory string) error {
	encoded, err := os.ReadFile(filepath.Join(directory, "SHA256SUMS"))
	if err != nil {
		return err
	}
	expected := append([]string{"run.json"}, requiredSupportingArtifacts...)
	sort.Strings(expected)
	entries := map[string]string{}
	for _, line := range strings.Split(string(encoded), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 || len(fields[0]) != 64 || filepath.Base(fields[1]) != fields[1] {
			return fmt.Errorf("scaletest: malformed SHA256SUMS entry %q", line)
		}
		if _, duplicate := entries[fields[1]]; duplicate {
			return fmt.Errorf("scaletest: duplicate SHA256SUMS entry %s", fields[1])
		}
		entries[fields[1]] = fields[0]
	}
	if len(entries) != len(expected) {
		return fmt.Errorf("scaletest: SHA256SUMS has %d entries, want %d", len(entries), len(expected))
	}
	for _, name := range expected {
		want, present := entries[name]
		if !present {
			return fmt.Errorf("scaletest: SHA256SUMS lacks %s", name)
		}
		artifact, err := FileArtifact(filepath.Join(directory, name))
		if err != nil {
			return err
		}
		if artifact.SHA256 != want {
			return fmt.Errorf("scaletest: SHA256SUMS mismatch for %s", name)
		}
	}
	return nil
}

func writeFileAtomic(path string, encoded []byte, mode os.FileMode) error {
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".artifact-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(mode); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(encoded); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}

func FileArtifact(path string) (artifact Artifact, err error) {
	file, err := os.Open(path)
	if err != nil {
		return Artifact{}, err
	}
	defer func() {
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
	}()
	hash := sha256.New()
	size, err := io.Copy(hash, file)
	if err != nil {
		return Artifact{}, err
	}
	mediaType := "application/json"
	switch filepath.Ext(path) {
	case ".jsonl":
		mediaType = "application/x-ndjson"
	case ".log":
		mediaType = "text/plain"
	}
	return Artifact{Path: filepath.Base(path), MediaType: mediaType, Bytes: size, SHA256: fmt.Sprintf("%x", hash.Sum(nil))}, nil
}
