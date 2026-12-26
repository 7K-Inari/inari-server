package agentfleet

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type unexpectedRunner struct{ calls int }

func (r *unexpectedRunner) Run(context.Context, string, ...string) (string, error) {
	r.calls++
	return "", fmt.Errorf("unexpected runner call")
}

func validGuardOptions(t *testing.T, shapePath string) LiveOptions {
	t.Helper()
	return LiveOptions{
		Preflight: PreflightConfig{
			ExpectedContext: "disposable-e2e", ExpectedNamespace: ExpectedNamespace, ExpectedIngress: ExpectedIngress,
			BaselineSHA: strings.Repeat("a", 40), BaselineImageDigest: "sha256:" + strings.Repeat("b", 64),
			TargetSHA: strings.Repeat("c", 40), TargetImageDigest: "sha256:" + strings.Repeat("d", 64),
			CapacityApproved: true, DiagnosticCapacityApproved: true, PgStatStatements: true,
			NativeOpenFGAMetrics: true, PrometheusCNPG: true, ResetOwnerApproved: true,
			BackupVerified: true, JanitorOwnerApproved: true, NoCompetingLoad: true,
			TokenTTLProven: true, BruteForceOff: true,
		},
		RunID: "e2e-provenance-load", OrgID: "org:e2e", ArtifactRoot: t.TempDir(), ShapePath: shapePath,
		DSN: "postgres://unused", SimulatorImage: "simulator:test",
		HarnessSHAs:   map[string]string{"inari-agent": strings.Repeat("e", 40), "inari-server": strings.Repeat("f", 40)},
		BackupCommand: "backup", SuspendResetCommand: "suspend", ResumeResetCommand: "resume",
		JanitorCommand: "janitor", ResetStateCommand: "reset-state", ExternalArtifactBase: "s3://evidence/agentfleet",
	}
}

func writeGuardShape(t *testing.T, shape CapturedShape) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "shape.json")
	if err := WritePrivateJSON(path, shape); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCandidateAndDiagnosticRequireTargetBeforeAnyRunnerCall(t *testing.T) {
	shape := validCapturedShape()
	baselinePath := writeBaselineManifest(t, shape.SHA256)
	for _, mode := range []string{"candidate", "diagnostic"} {
		for _, missing := range []string{"sha", "digest", "both"} {
			t.Run(mode+"/"+missing, func(t *testing.T) {
				shapePath := writeGuardShape(t, shape)
				opts := validGuardOptions(t, shapePath)
				switch missing {
				case "sha":
					opts.Preflight.TargetSHA = ""
				case "digest":
					opts.Preflight.TargetImageDigest = ""
				default:
					opts.Preflight.TargetSHA = ""
					opts.Preflight.TargetImageDigest = ""
				}
				runner := &unexpectedRunner{}
				opts.Runner = runner
				orchestrator := &Orchestrator{opts: opts}
				var err error
				if mode == "candidate" {
					err = orchestrator.RunCandidate(context.Background(), baselinePath)
				} else {
					err = orchestrator.RunDiagnostic200(context.Background(), baselinePath)
				}
				if err == nil || !strings.Contains(err.Error(), "target") {
					t.Fatalf("missing target %s error = %v", missing, err)
				}
				if runner.calls != 0 {
					t.Fatalf("missing target caused %d runner calls", runner.calls)
				}
			})
		}
	}
}

func TestComparisonLinkGuardRejectsMissingProvenanceBeforeRunner(t *testing.T) {
	shape := validCapturedShape()
	for _, mode := range []string{"candidate", "diagnostic-200"} {
		for _, missing := range []string{"run", "manifest", "shape"} {
			t.Run(mode+"/"+missing, func(t *testing.T) {
				opts := validGuardOptions(t, writeGuardShape(t, shape))
				opts.BaselineRunID = "e2e-baseline-load"
				opts.BaselineManifestSHA256 = strings.Repeat("a", 64)
				opts.BaselineShapeSHA256 = shape.SHA256
				switch missing {
				case "run":
					opts.BaselineRunID = ""
				case "manifest":
					opts.BaselineManifestSHA256 = ""
				case "shape":
					opts.BaselineShapeSHA256 = ""
				}
				runner := &unexpectedRunner{}
				opts.Runner = runner
				orchestrator := &Orchestrator{opts: opts}
				err := orchestrator.runFleet(context.Background(), mode)
				if err == nil || !strings.Contains(err.Error(), "baseline") {
					t.Fatalf("missing baseline %s error = %v", missing, err)
				}
				if runner.calls != 0 {
					t.Fatalf("missing baseline %s caused %d runner calls", missing, runner.calls)
				}
			})
		}
	}
}

func TestBaselineIdentityIsRequiredEvenWhenTargetIsPresent(t *testing.T) {
	shapePath := writeGuardShape(t, validCapturedShape())
	opts := validGuardOptions(t, shapePath)
	opts.Preflight.BaselineSHA = ""
	opts.Preflight.BaselineImageDigest = ""
	runner := &unexpectedRunner{}
	opts.Runner = runner
	orchestrator := &Orchestrator{opts: opts}
	err := orchestrator.RunBaseline(context.Background())
	if err == nil || !strings.Contains(err.Error(), "baseline SHA/digest") {
		t.Fatalf("missing baseline identity error = %v", err)
	}
	if runner.calls != 0 {
		t.Fatalf("missing baseline identity caused %d runner calls", runner.calls)
	}
}

func TestLoadBaselineManifestRejectsEmptyRunID(t *testing.T) {
	path := writeBaselineManifest(t, validCapturedShape().SHA256)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var manifest RunManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	manifest.RunID = ""
	raw, err = json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBaselineManifest(path); err == nil || !strings.Contains(err.Error(), "run ID") {
		t.Fatalf("empty baseline run ID error = %v", err)
	}
}

type shapeReplacingRunner struct {
	shapePath   string
	replacement CapturedShape
	suspend     string
	calls       int
}

func (r *shapeReplacingRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	r.calls++
	joined := name + " " + strings.Join(args, " ")
	if name == r.suspend {
		if err := WritePrivateJSON(r.shapePath, r.replacement); err != nil {
			return "", err
		}
		return "", nil
	}
	switch {
	case strings.Contains(joined, "config current-context"):
		return "disposable-e2e", nil
	case strings.Contains(joined, "get namespace"):
		return "inari-e2e", nil
	case strings.Contains(joined, "get httproute"):
		return ExpectedIngress + " " + ExpectedAgentIngress, nil
	case strings.Contains(joined, "get deployments"):
		return `{"items":[{"metadata":{"name":"inari-server"},"spec":{"replicas":2}}]}`, nil
	case strings.Contains(joined, "get nodes"):
		return `{"items":[{"metadata":{"name":"node-a"},"spec":{"unschedulable":false}}]}`, nil
	case name == "reset-state":
		return `{"desiredState":"enabled","schedule":"0 * * * *","nextRun":"2026-12-25T01:00:00Z"}`, nil
	default:
		return "", nil // backup/resume/rollout/cleanup fakes; no external command executes.
	}
}

func TestDiagnosticRejectsShapeReplacementBeforeFixtureSetup(t *testing.T) {
	shape := validCapturedShape()
	shapePath := writeGuardShape(t, shape)
	baselinePath := writeBaselineManifest(t, shape.SHA256)
	replacement := shape
	replacement.Samples = nil // Valid sealed shape, but later generation fails if the mismatch guard is absent.
	replacement = sealCapturedShape(replacement)
	opts := validGuardOptions(t, shapePath)
	runner := &shapeReplacingRunner{shapePath: shapePath, replacement: replacement, suspend: "suspend"}
	opts.Runner = runner
	orchestrator := &Orchestrator{opts: opts}
	err := orchestrator.RunDiagnostic200(context.Background(), baselinePath)
	if err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("replacement shape error = %v", err)
	}
	if orchestrator.fixture != nil || orchestrator.database != nil {
		t.Fatal("replacement shape reached fixture/database setup")
	}
	if runner.calls == 0 {
		t.Fatal("race runner did not execute")
	}
}
