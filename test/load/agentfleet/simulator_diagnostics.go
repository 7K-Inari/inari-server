package agentfleet

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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
