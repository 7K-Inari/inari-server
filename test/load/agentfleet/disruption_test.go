package agentfleet

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type recoveryPreflightRunner struct{ calls int }

func (r *recoveryPreflightRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	r.calls++
	joined := name + " " + strings.Join(args, " ")
	switch {
	case strings.Contains(joined, "config current-context"):
		return "disposable-e2e", nil
	case strings.Contains(joined, "get namespace"):
		return "namespace/inari-e2e", nil
	case strings.Contains(joined, "get httproute"):
		return ExpectedIngress + " " + ExpectedAgentIngress, nil
	case strings.Contains(joined, "get deployments"):
		return `{"items":[{"metadata":{"name":"inari-server"},"spec":{"replicas":2}}]}`, nil
	case strings.Contains(joined, "get nodes"):
		return `{"items":[{"metadata":{"name":"node-a"},"spec":{"unschedulable":false}}]}`, nil
	case name == "reset-state":
		return `{"desiredState":"enabled","schedule":"0 * * * *","nextRun":"2026-12-25T01:00:00Z"}`, nil
	case strings.Contains(joined, "rollout status"):
		return "", nil
	default:
		return "", errors.New("unexpected preflight command: " + joined)
	}
}

func validRecoveryExecution() EventRecoveryExecution {
	return EventRecoveryExecution{
		Report:  EvaluateEventRecovery(validEventRecoveryInput()),
		Cleanup: completeCleanupEvidence(),
	}
}

func TestRunDisruptionWritesSanitizedEventRecoveryManifest(t *testing.T) {
	opts := validGuardOptions(t, "")
	opts.EventRecoveryCleanupCommand = "/approved/cleanup"
	preflight := &recoveryPreflightRunner{}
	opts.Runner = preflight
	calls := 0
	opts.EventRecoveryExecutor = EventRecoveryExecutorFunc(func(_ context.Context, got LiveOptions) (EventRecoveryExecution, error) {
		calls++
		if got.RunID != opts.RunID {
			t.Fatalf("executor run ID = %q", got.RunID)
		}
		return validRecoveryExecution(), nil
	})
	orchestrator := &Orchestrator{opts: opts}
	if err := orchestrator.RunDisruption(context.Background(), EventRecoveryCase); err != nil {
		t.Fatalf("event recovery execution: %v", err)
	}
	if calls != 1 || preflight.calls == 0 {
		t.Fatalf("executor/preflight calls = %d/%d", calls, preflight.calls)
	}
	path := filepath.Join(opts.ArtifactRoot, "evidence", "v1", opts.RunID, "manifest.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var manifest RunManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Mode != EventRecoveryCase || manifest.EventRecovery == nil || manifest.EventRecovery.Status != "PASS" || !manifest.Cleanup.Complete() {
		t.Fatalf("manifest = %+v", manifest)
	}
	if strings.Contains(string(raw), "victim-token") || strings.Contains(string(raw), "survivor-token") {
		t.Fatal("manifest leaked claim identities")
	}
}

func TestRunDisruptionRejectsMissingProvenanceBeforeAnyCall(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*LiveOptions)
	}{
		{"target SHA", func(opts *LiveOptions) { opts.Preflight.TargetSHA = "" }},
		{"target digest", func(opts *LiveOptions) { opts.Preflight.TargetImageDigest = "" }},
		{"run ID", func(opts *LiveOptions) { opts.RunID = "" }},
		{"executor", func(opts *LiveOptions) { opts.EventRecoveryExecutor = nil }},
		{"relative cleanup command", func(opts *LiveOptions) { opts.EventRecoveryCleanupCommand = "cleanup" }},
		{"process isolated metrics", func(opts *LiveOptions) {
			opts.EventRecoveryExecutor = &ProcessEventRecoveryExecutor{TestBinary: "/test", ServerBinary: "/server"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := validGuardOptions(t, "")
			tc.mutate(&opts)
			runner := &unexpectedRunner{}
			opts.Runner = runner
			orchestrator := &Orchestrator{opts: opts}
			if err := orchestrator.RunDisruption(context.Background(), EventRecoveryCase); err == nil {
				t.Fatal("missing recovery prerequisite passed")
			}
			if runner.calls != 0 {
				t.Fatalf("missing prerequisite caused %d runner calls", runner.calls)
			}
		})
	}
	if err := (&Orchestrator{}).RunDisruption(context.Background(), "ownership"); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("unsupported disruption error = %v", err)
	}
}

func TestDisruptionCLIRequiresExecuteAndKnownCase(t *testing.T) {
	if err := RunCLI(context.Background(), []string{"disruption", "--case", EventRecoveryCase}); err == nil || !strings.Contains(err.Error(), "--execute") {
		t.Fatalf("missing --execute error = %v", err)
	}
	if err := RunCLI(context.Background(), []string{"disruption", "--execute", "--case", "unknown"}); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("unknown case error = %v", err)
	}
}
