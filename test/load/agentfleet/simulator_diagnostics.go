package agentfleet

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"time"
)

// captureSimulatorDiagnostics retains protected diagnostics before cleanup.
// It never prints pod specs or log bodies to the command output.
func (o *Orchestrator) captureSimulatorDiagnostics(ctx context.Context, scenario string, shard int) string {
	directory := filepath.Join(o.opts.ArtifactRoot, "raw", o.opts.RunID)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return directory
	}
	name := fmt.Sprintf("%s-shard-%d", o.opts.RunID, shard)
	prefix := filepath.Join(directory, fmt.Sprintf("simulator-%s-shard-%d", scenario, shard))
	if raw, err := exec.CommandContext(ctx, "kubectl", "--namespace", ExpectedNamespace, "get", "pods", "-l", "agentfleet/run-id="+o.opts.RunID, "-o", "json").CombinedOutput(); err == nil {
		_ = os.WriteFile(prefix+"-pods.json", raw, 0o600)
	}
	for _, capture := range []struct {
		suffix   string
		previous bool
	}{{"current", false}, {"previous", true}} {
		args := []string{"--namespace", ExpectedNamespace, "logs", "deployment/" + name, "--all-containers=true", "--prefix=true", "--tail=160"}
		if capture.previous {
			args = append(args, "--previous=true")
		}
		if raw, err := exec.CommandContext(ctx, "kubectl", args...).CombinedOutput(); err == nil {
			_ = os.WriteFile(prefix+"-"+capture.suffix+".log", raw, 0o600)
		}
	}
	return directory
}

// captureResyncDiagnostics retains per-shard terminal state while simulators
// are still alive. Summaries contain no mounted identity material.
func (o *Orchestrator) captureResyncDiagnostics(pending map[string]time.Time, expected map[string]string) string {
	directory := filepath.Join(o.opts.ArtifactRoot, "raw", o.opts.RunID)
	_ = os.MkdirAll(directory, 0o700)
	pendingIDs := make([]string, 0, len(pending))
	for clusterID := range pending {
		pendingIDs = append(pendingIDs, clusterID)
	}
	sort.Strings(pendingIDs)
	report := map[string]any{
		"pendingClusterIds": pendingIDs,
		"pendingCount":      len(pendingIDs),
		"expectedCount":     len(expected),
		"shards":            map[string]any{},
	}
	if o.database == nil {
		report["databaseError"] = "database unavailable"
	} else {
		states := []map[string]any{}
		for _, clusterID := range pendingIDs {
			state := map[string]any{"clusterId": clusterID}
			var checksum string
			var lastSeen time.Time
			if err := o.database.Pool.QueryRow(context.Background(), `SELECT capability_checksum, last_seen_at FROM clusters WHERE id = $1`, clusterID).Scan(&checksum, &lastSeen); err != nil {
				state["error"] = err.Error()
			} else {
				state["capabilityChecksum"] = checksum
				state["lastSeenAt"] = lastSeen
				var capabilities int
				if err := o.database.Pool.QueryRow(context.Background(), `SELECT count(*) FROM capabilities WHERE cluster_id = $1`, clusterID).Scan(&capabilities); err != nil {
					state["error"] = err.Error()
				} else {
					state["capabilityRows"] = capabilities
				}
			}
			states = append(states, state)
		}
		report["clusterStates"] = states
	}
	shards := report["shards"].(map[string]any)
	for shard := 0; shard < 4; shard++ {
		key := fmt.Sprintf("shard-%d", shard)
		summaries, err := o.shardSummaries(shard)
		if err != nil {
			shards[key] = map[string]string{"error": err.Error()}
			continue
		}
		shards[key] = map[string]any{"summaries": summaries}
	}
	path := filepath.Join(directory, "warmup-resync-diagnostics.json")
	_ = WritePrivateJSON(path, report)
	return path
}
