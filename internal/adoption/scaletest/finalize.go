package scaletest

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type RunnerCleanup struct {
	Status          string `json:"status"`
	DurationMS      int64  `json:"durationMs"`
	Residual        int    `json:"residual"`
	OOMKilled       bool   `json:"oomKilled"`
	Restarts        int    `json:"restarts"`
	DockerVersion   string `json:"dockerVersion"`
	PostgresImage   string `json:"postgresImage"`
	PostgresDigest  string `json:"postgresDigest"`
	PostgresCPUs    string `json:"postgresCpus"`
	PostgresMemory  int64  `json:"postgresMemoryBytes"`
	Kernel          string `json:"kernel"`
	Storage         string `json:"storage"`
	HostMemoryBytes int64  `json:"hostMemoryBytes"`
}

// FinalizeEvidence adds runner-owned measurements and applies resource and
// cleanup budgets only after the disposable container has been handled.
func FinalizeEvidence(evidencePath, cleanupPath, statsPath string) error {
	evidence, err := ReadEvidence(evidencePath)
	if err != nil {
		return err
	}
	encoded, err := os.ReadFile(cleanupPath)
	if err != nil {
		return err
	}
	var cleanup RunnerCleanup
	if err := json.Unmarshal(encoded, &cleanup); err != nil {
		return err
	}
	peak, samples, err := dockerStatsPeak(statsPath)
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
		if phase.Status != "PASS" {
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
	}
	for _, path := range []string{cleanupPath, statsPath} {
		artifact, err := FileArtifact(path)
		if err == nil {
			evidence.Artifacts = append(evidence.Artifacts, artifact)
		}
	}
	if len(failures) > 0 {
		evidence.Run.Status = "FAIL"
		if evidence.Run.FailedPhase == "" {
			evidence.Run.FailedPhase = failures[0]
		}
	} else {
		evidence.Run.Status = "PASS"
		evidence.Run.FailedPhase = ""
	}
	evidence.Run.FinishedAt = time.Now().UTC()
	return WriteEvidence(evidencePath, evidence)
}

func dockerStatsPeak(path string) (int64, int, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer file.Close()
	var peak int64
	samples := 0
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var row map[string]string
		if err := json.Unmarshal(scanner.Bytes(), &row); err != nil {
			continue
		}
		usage := strings.TrimSpace(strings.Split(row["MemUsage"], "/")[0])
		value, err := parseDockerBytes(usage)
		if err != nil {
			continue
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

func FileArtifact(path string) (Artifact, error) {
	file, err := os.Open(path)
	if err != nil {
		return Artifact{}, err
	}
	defer file.Close()
	hash := sha256.New()
	size, err := io.Copy(hash, file)
	if err != nil {
		return Artifact{}, err
	}
	return Artifact{Path: filepath.Base(path), MediaType: "application/json", Bytes: size, SHA256: fmt.Sprintf("%x", hash.Sum(nil))}, nil
}
