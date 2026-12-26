package agentfleet

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestEvaluateRestorationRequiresExactObservedState(t *testing.T) {
	nextRun := time.Date(2026, 12, 22, 2, 0, 0, 0, time.UTC)
	original := RestorationState{
		Deployments: map[string]int32{"inari-server": 2, "keycloak": 2}, Nodes: map[string]bool{"node-a": false, "node-b": true},
		Reset: ResetState{DesiredState: "enabled", Schedule: "0 2 * * *", NextRun: nextRun},
	}
	observed := RestorationState{
		Deployments: map[string]int32{"inari-server": 2, "keycloak": 2}, Nodes: map[string]bool{"node-a": false, "node-b": true},
		Reset: ResetState{DesiredState: "enabled", Schedule: "0 2 * * *", NextRun: nextRun},
	}
	evidence, err := evaluateRestoration(original, observed)
	if err != nil || !evidence.OriginalCaptured || !evidence.FinalObserved || !evidence.ObservedNextRun.Equal(nextRun) {
		t.Fatalf("valid restoration = %+v, err=%v", evidence, err)
	}
	observed.Deployments["inari-server"] = 1
	if _, err := evaluateRestoration(original, observed); err == nil {
		t.Fatal("replica drift passed")
	}
	observed.Deployments["inari-server"] = 2
	observed.Nodes["node-a"] = true
	if _, err := evaluateRestoration(original, observed); err == nil {
		t.Fatal("node scheduling drift passed")
	}
	observed.Nodes["node-a"] = false
	observed.Reset.NextRun = nextRun.Add(time.Hour)
	if _, err := evaluateRestoration(original, observed); err == nil {
		t.Fatal("next-run drift passed")
	}
}

type restorationRunner struct {
	nextRun time.Time
}

func (r restorationRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	joined := strings.Join(args, " ")
	switch {
	case name == "kubectl" && strings.Contains(joined, "get deployments"):
		return `{"items":[{"metadata":{"name":"inari-server"},"spec":{"replicas":2}}]}`, nil
	case name == "kubectl" && strings.Contains(joined, "get nodes"):
		return `{"items":[{"metadata":{"name":"node-a"},"spec":{"unschedulable":false}}]}`, nil
	case name == "/approved/reset-state":
		return `{"desiredState":"enabled","schedule":"0 2 * * *","nextRun":"` + r.nextRun.Format(time.RFC3339) + `"}`, nil
	default:
		return "", context.Canceled
	}
}

func TestObserveRestorationStateReadsDesiredAndNextRunState(t *testing.T) {
	nextRun := time.Date(2026, 12, 22, 2, 0, 0, 0, time.UTC)
	state, err := observeRestorationState(context.Background(), restorationRunner{nextRun: nextRun}, "e2e-run-load", "/approved/reset-state")
	if err != nil {
		t.Fatal(err)
	}
	if state.Deployments["inari-server"] != 2 || len(state.Nodes) != 1 || state.Reset.Schedule != "0 2 * * *" || !state.Reset.NextRun.Equal(nextRun) {
		t.Fatalf("observed restoration state = %+v", state)
	}
}

type cleanupRunner struct {
	resetCalls int
}

func (r *cleanupRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	joined := strings.Join(args, " ")
	switch {
	case name == "kubectl" && strings.Contains(joined, "current-context"):
		return "disposable-e2e", nil
	case name == "kubectl" && strings.Contains(joined, "hostnames"):
		return ExpectedIngress + " " + ExpectedAgentIngress, nil
	case name == "kubectl" && strings.Contains(joined, "get deployments"):
		return `{"items":[{"metadata":{"name":"inari-server"},"spec":{"replicas":2}}]}`, nil
	case name == "kubectl" && strings.Contains(joined, "get nodes"):
		return `{"items":[{"metadata":{"name":"node-a"},"spec":{"unschedulable":false}}]}`, nil
	case name == "kubectl":
		return "", nil
	case name == "/approved/reset-state":
		r.resetCalls++
		return `{"desiredState":"enabled","schedule":"0 2 * * *","nextRun":"2026-12-22T02:00:00Z"}`, nil
	default:
		return "", nil
	}
}

type failingRoundTripper struct{}

func (failingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("offline canary failure")
}

func TestEarlyBaselineFailureStillObservesRestoration(t *testing.T) {
	runner := &cleanupRunner{}
	o := &Orchestrator{opts: LiveOptions{
		Preflight: validPreflight(), RunID: "e2e-run-load", OrgID: "org:e2e", ArtifactRoot: t.TempDir(), DSN: "offline", SimulatorImage: "agentfleet:test",
		Runner: runner, BackupCommand: "/approved/backup", SuspendResetCommand: "/approved/suspend", ResumeResetCommand: "/approved/resume", ResetStateCommand: "/approved/reset-state", JanitorCommand: "/approved/janitor",
		ExternalArtifactBase: "s3://evidence/agentfleet", HarnessSHAs: map[string]string{"inari-agent": strings.Repeat("a", 40), "inari-server": strings.Repeat("b", 40)},
		Canary: CanaryOptions{PersonaPassword: "offline", ControlTokenFile: "/offline/control", ChartPath: "/offline/chart", HTTPClient: &http.Client{Transport: failingRoundTripper{}}},
	}}
	if err := o.RunBaseline(context.Background()); err == nil {
		t.Fatal("expected offline canary failure")
	}
	if runner.resetCalls < 2 {
		t.Fatalf("reset state observations = %d, want original and final", runner.resetCalls)
	}
}

func TestCleanupNeverAssumesRestorationWithoutObservedState(t *testing.T) {
	evidence := (&Orchestrator{}).cleanup(context.Background())
	if evidence.ReplicasRestored || evidence.NodesRestored || evidence.ResetRestored {
		t.Fatalf("unobserved restoration passed: %+v", evidence)
	}
}
