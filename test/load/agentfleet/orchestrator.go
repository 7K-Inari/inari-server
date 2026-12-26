package agentfleet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/7K-Inari/inari-server/internal/db"
)

// LiveOptions binds all state for one run. Secret values enter only through
// files/environment and are never added to the manifest.
type LiveOptions struct {
	Preflight                   PreflightConfig
	RunID                       string
	OrgID                       string
	ArtifactRoot                string
	ShapePath                   string
	DSN                         string
	Keycloak                    KeycloakConfig
	OpenFGA                     TupleWriter
	Prometheus                  *PrometheusClient
	Canary                      CanaryOptions
	SimulatorImage              string
	HarnessSHAs                 map[string]string
	Runner                      CommandRunner
	BackupCommand               string
	SuspendResetCommand         string
	ResumeResetCommand          string
	JanitorCommand              string
	ExternalArtifactBase        string
	ResetStateCommand           string
	BaselineRunID               string
	BaselineManifestSHA256      string
	BaselineShapeSHA256         string
	Profile                     DatasetProfile
	Scenarios                   []Scenario
	EventRecoveryExecutor       EventRecoveryExecutor
	EventRecoveryCleanupCommand string
	DirectedExecutor            DirectedStreamExecutor
	ServerPodA                  string
	ServerPodB                  string
	EventRateMultiplier         int
	Events2xEvidence            *ClosedEpochEvidence
}

type RedeliveredCommand struct {
	ClusterID     string    `json:"clusterId"`
	CommandID     string    `json:"commandId"`
	RedeliveredAt time.Time `json:"redeliveredAt"`
	TerminalACKAt time.Time `json:"terminalAckAt,omitempty"`
}

type Orchestrator struct {
	opts            LiveOptions
	mode            string
	fixture         *FleetFixture
	database        *db.DB
	shape           ShapeSummary
	capturedShape   *CapturedShape
	datasetURI      string
	events2xReport  *Events2xReport
	results         []ScenarioResult
	extensionSecret string
	evidence        EvidenceStore
	artifacts       map[string]ArtifactReference
	restoration     *RestorationState
	cleanupDone     bool
	cleanupResult   CleanupEvidence
}

func (o *Orchestrator) RunBaseline(ctx context.Context) error {
	return o.runFleet(ctx, "pre-cleanup-baseline")
}

func (o *Orchestrator) runFleet(ctx context.Context, mode string) (retErr error) {
	o.mode = mode
	o.opts.Preflight.Mode = mode
	if err := o.validate(); err != nil {
		return err
	}
	if err := RunPreflight(ctx, o.opts.Preflight, o.runner()); err != nil {
		return err
	}
	if err := o.captureOriginalRestoration(ctx); err != nil {
		return err
	}
	if err := o.runApprovedCommand(ctx, o.opts.BackupCommand); err != nil {
		return err
	}
	defer func() {
		if o.cleanupDone {
			return
		}
		evidence := o.cleanup(context.Background())
		if !evidence.Complete() {
			retErr = errors.Join(retErr, errors.New("agentfleet: cleanup/restoration is incomplete"))
		}
	}()
	if err := o.runApprovedCommand(ctx, o.opts.SuspendResetCommand); err != nil {
		return err
	}

	shapePath := o.opts.ShapePath
	if shapePath == "" {
		shape, summary, err := RunCanaryAndCapture(ctx, o.opts.Canary)
		if err != nil {
			return err
		}
		o.shape = summary
		shapePath = filepath.Join(o.opts.ArtifactRoot, "raw", "shape.json")
		if err := WritePrivateJSON(shapePath, shape); err != nil {
			return err
		}
	}
	shape, err := LoadCapturedShape(shapePath)
	if err != nil {
		return err
	}
	o.capturedShape = &shape
	if (mode == "candidate" || mode == "diagnostic-200") && shape.SHA256 != o.opts.BaselineShapeSHA256 {
		return fmt.Errorf("agentfleet: %s shape differs from the linked baseline", mode)
	}
	if o.shape.Source == "" {
		o.shape = summarizeCapturedShape(shape)
	}
	fixture, err := GenerateFleetForProfile(shape, o.opts.RunID, o.opts.OrgID, o.opts.Profile)
	if err != nil {
		return err
	}
	if o.opts.EventRateMultiplier != 0 {
		if err := applyEventRateMultiplier(&fixture.Dataset, o.opts.EventRateMultiplier); err != nil {
			return err
		}
	}
	o.fixture = fixture
	if err := o.setup(ctx); err != nil {
		evidence := o.cleanup(context.Background())
		if !evidence.Complete() {
			return errors.Join(err, errors.New("agentfleet: partial setup cleanup/restoration is incomplete"))
		}
		return err
	}
	if mode == DiagnosticEvents2x {
		generationErr := o.runEvents2xGeneration(ctx)
		manifest := o.manifest()
		manifest.Cleanup = o.cleanup(ctx)
		o.finishEvents2x(manifest.Cleanup, generationErr)
		writeErr := o.writeManifest(manifest)
		if generationErr != nil {
			return errors.Join(generationErr, writeErr)
		}
		if !manifest.Cleanup.Complete() {
			return errors.Join(errors.New("agentfleet: events-2x cleanup/restoration is incomplete"), writeErr)
		}
		return writeErr
	}
	manifest := o.manifest()
	scenarios := o.opts.Scenarios
	if len(scenarios) == 0 {
		scenarios = ApprovedScenarios()
	}
	for _, scenario := range scenarios {
		if scenario.ID == "S5" {
			continue // S5 is measured as the final 11-minute S1 overlay.
		}
		result, err := o.runScenario(ctx, scenario)
		o.results = append(o.results, result)
		if err != nil {
			manifest.Scenarios = o.results
			manifest.Cleanup = o.cleanup(context.Background())
			if writeErr := o.writeManifest(manifest); writeErr != nil {
				return errors.Join(err, writeErr)
			}
			return err
		}
	}
	order := map[string]int{"S1": 1, "S2": 2, "S3": 3, "S4": 4, "S5": 5}
	sort.Slice(o.results, func(i, j int) bool { return order[o.results[i].ID] < order[o.results[j].ID] })
	manifest.Scenarios = o.results
	manifest.Cleanup = o.cleanup(context.Background())
	if !manifest.Cleanup.Complete() {
		cleanupErr := errors.New("agentfleet: cleanup/restoration is incomplete")
		if writeErr := o.writeManifest(manifest); writeErr != nil {
			return errors.Join(cleanupErr, writeErr)
		}
		return cleanupErr
	}
	return o.writeManifest(manifest)
}

func (o *Orchestrator) finishEvents2x(cleanup CleanupEvidence, generationErr error) {
	if o.events2xReport == nil {
		return
	}
	if !o.events2xReport.DrainStart.IsZero() {
		o.events2xReport.DrainSeconds = time.Since(o.events2xReport.DrainStart).Seconds()
	}
	o.events2xReport.Residuals = len(cleanup.Residuals)
	if generationErr == nil && cleanup.Complete() {
		o.events2xReport.Status = "COMPLETE"
		return
	}
	o.events2xReport.Status = "INCOMPLETE"
	o.events2xReport.FirstBottleneck = "not_determinable"
	o.events2xReport.BottleneckCandidates = append([]string(nil), cleanup.Residuals...)
}

func (o *Orchestrator) captureOriginalRestoration(ctx context.Context) error {
	state, err := observeRestorationState(ctx, o.runner(), o.opts.RunID, o.opts.ResetStateCommand)
	if err != nil {
		return err
	}
	o.restoration = &state
	reference, err := o.evidence.WriteJSON("restoration-original.json", state)
	if err != nil {
		return err
	}
	o.artifacts["restoration-original"] = reference
	return nil
}

func (o *Orchestrator) verifyRestoration(ctx context.Context, evidence *CleanupEvidence) {
	if o.evidence.RunID == "" {
		o.evidence = EvidenceStore{ArtifactRoot: o.opts.ArtifactRoot, RunID: o.opts.RunID, ExternalBase: o.opts.ExternalArtifactBase}
	}
	if o.artifacts == nil {
		o.artifacts = map[string]ArtifactReference{}
	}
	if o.restoration == nil {
		state, err := loadRestorationState(filepath.Join(o.opts.ArtifactRoot, "raw", o.opts.RunID, "restoration-original.json"))
		if err != nil {
			evidence.Residuals = append(evidence.Residuals, "original restoration state unavailable")
			return
		}
		o.restoration = &state
	}
	evidence.Restoration.OriginalCaptured = true
	evidence.Restoration.ExpectedNextRun = o.restoration.Reset.NextRun
	evidence.Restoration.Schedule = o.restoration.Reset.Schedule
	observed, err := observeRestorationState(ctx, o.runner(), o.opts.RunID, o.opts.ResetStateCommand)
	if err != nil {
		evidence.Residuals = append(evidence.Residuals, "final restoration observation failed")
		return
	}
	restoration, err := evaluateRestoration(*o.restoration, observed)
	evidence.Restoration = restoration
	if err != nil {
		evidence.Residuals = append(evidence.Residuals, err.Error())
		return
	}
	reference, err := o.evidence.WriteJSON("restoration-final.json", observed)
	if err != nil {
		evidence.Residuals = append(evidence.Residuals, "final restoration evidence was not retained")
		return
	}
	o.artifacts["restoration-final"] = reference
	evidence.ReplicasRestored = true
	evidence.NodesRestored = true
	evidence.ResetRestored = true
}

func (o *Orchestrator) validate() error {
	if err := ValidatePreflight(o.opts.Preflight); err != nil {
		return err
	}
	if o.mode == "candidate" || o.mode == "diagnostic-200" {
		if !validRunID(o.opts.BaselineRunID) || !exactHex(o.opts.BaselineManifestSHA256, 32) || !exactHex(o.opts.BaselineShapeSHA256, 32) {
			return errors.New("agentfleet: candidate/diagnostic baseline run, manifest digest and linked shape are required")
		}
	}
	if !validRunID(o.opts.RunID) || o.opts.OrgID == "" || o.opts.ArtifactRoot == "" || o.opts.DSN == "" || o.opts.SimulatorImage == "" {
		return errors.New("agentfleet: run ID, org, artifact root, DSN and simulator image are required")
	}
	if o.opts.BackupCommand == "" || o.opts.SuspendResetCommand == "" || o.opts.ResumeResetCommand == "" || o.opts.JanitorCommand == "" {
		return errors.New("agentfleet: approved backup/reset/janitor commands are required")
	}
	if !exactHex(o.opts.HarnessSHAs["inari-agent"], 20) || !exactHex(o.opts.HarnessSHAs["inari-server"], 20) {
		return errors.New("agentfleet: exact agent/server harness SHAs are required")
	}
	if o.opts.ExternalArtifactBase == "" {
		return errors.New("agentfleet: external artifact base URI is required")
	}
	if o.opts.ResetStateCommand == "" {
		return errors.New("agentfleet: reset state observation command is required")
	}
	o.evidence = EvidenceStore{ArtifactRoot: o.opts.ArtifactRoot, RunID: o.opts.RunID, ExternalBase: o.opts.ExternalArtifactBase}
	o.artifacts = map[string]ArtifactReference{}
	return nil
}

func (o *Orchestrator) runner() CommandRunner {
	if o.opts.Runner != nil {
		return o.opts.Runner
	}
	return ExecRunner{}
}

func (o *Orchestrator) recordEvidence(result *ScenarioResult, scenario, name string, value any) error {
	if result.Evidence == nil {
		result.Evidence = map[string]string{}
	}
	if o.artifacts == nil {
		o.artifacts = map[string]ArtifactReference{}
	}
	reference, err := o.evidence.WriteJSON(scenario+"/"+name+".json", value)
	if err != nil {
		return err
	}
	key := scenario + "/" + name
	o.artifacts[key] = reference
	result.Evidence[name] = key
	return nil
}

func (o *Orchestrator) recordK6Artifacts(result *ScenarioResult, scenario string) error {
	if scenario == "S4" {
		return nil
	}
	matches, err := filepath.Glob(filepath.Join(o.opts.ArtifactRoot, "raw", o.opts.RunID+"-"+strings.ToLower(scenario)+"-*"))
	if err != nil {
		return err
	}
	expected := 2
	if scenario == "S5" {
		expected = 4
	}
	if len(matches) != expected {
		return fmt.Errorf("agentfleet: %s k6 raw artifact count = %d, want %d", scenario, len(matches), expected)
	}
	if result.Evidence == nil {
		result.Evidence = map[string]string{}
	}
	if o.artifacts == nil {
		o.artifacts = map[string]ArtifactReference{}
	}
	for _, path := range matches {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		name := "k6-" + filepath.Base(path)
		reference, err := o.evidence.Write(scenario+"/"+name, raw)
		if err != nil {
			return err
		}
		key := scenario + "/" + name
		o.artifacts[key] = reference
		result.Evidence[name] = key
	}
	return nil
}

func (o *Orchestrator) runApprovedCommand(ctx context.Context, path string) error {
	if path == "" {
		return errors.New("agentfleet: approved command path is empty")
	}
	if _, err := o.runner().Run(ctx, path); err != nil {
		return fmt.Errorf("agentfleet: approved command %s failed: %w", filepath.Base(path), err)
	}
	return nil
}

func (o *Orchestrator) setup(ctx context.Context) error {
	database, err := db.Connect(ctx, o.opts.DSN)
	if err != nil {
		return err
	}
	o.database = database
	if err := SeedFixture(ctx, database, o.fixture); err != nil {
		return err
	}
	keycloak := NewKeycloakManager(o.opts.Keycloak)
	identities, err := keycloak.ProvisionClusters(ctx, o.fixture)
	if err != nil {
		return err
	}
	extensionSecret, err := keycloak.ProvisionExtension(ctx, o.fixture)
	if err != nil {
		return err
	}
	o.extensionSecret = extensionSecret
	if err := o.opts.OpenFGA.Write(ctx, ParentAssignments(o.fixture), false); err != nil {
		return err
	}
	rawDir := filepath.Join(o.opts.ArtifactRoot, "raw")
	if err := os.MkdirAll(rawDir, 0o700); err != nil {
		return err
	}
	datasetPath := filepath.Join(rawDir, "dataset.json")
	if err := WritePrivateJSON(datasetPath, o.fixture.Dataset); err != nil {
		return err
	}
	if err := o.deliverDataset(ctx, datasetPath); err != nil {
		return err
	}
	for shard := 0; shard < 4; shard++ {
		start, end := shard*len(identities)/4, (shard+1)*len(identities)/4
		path := filepath.Join(rawDir, fmt.Sprintf("identities-%d.json", shard))
		if err := WritePrivateJSON(path, identities[start:end]); err != nil {
			return err
		}
		if err := applyNamespacedFile(ctx, "secret", fmt.Sprintf("agentfleet-identities-%d", shard), "identities.json", path); err != nil {
			return err
		}
	}
	if err := applyNamespacedFile(ctx, "secret", "agentfleet-control", "token", o.opts.Canary.ControlTokenFile); err != nil {
		return err
	}
	if err := o.applySimulator(ctx, "S5"); err != nil {
		return err
	}
	// Warm-up uses a different scenario argument so the subsequent S1 apply
	// rolls fresh pods and excludes setup/reconnect observations from S1. It
	// also establishes a real persisted checksum for every later comparison.
	expected, err := o.forceResync(ctx, o.clusterIDs())
	if err != nil {
		return err
	}
	if err := o.reconnect(ctx, o.clusterIDs()); err != nil {
		return err
	}
	_, err = o.waitResync(ctx, expected, 120)
	return err
}

func applyNamespacedFile(ctx context.Context, kind, name, key, path string) error {
	return applyNamespacedFileInNamespace(ctx, ExpectedNamespace, kind, name, key, path)
}

func namespacedFileCreateArgs(namespace, kind, name, key, path string) ([]string, error) {
	args := []string{"--namespace", namespace, "create", kind}
	switch kind {
	case "secret":
		args = append(args, "generic")
	case "configmap":
	default:
		return nil, fmt.Errorf("agentfleet: unsupported namespaced file kind %q", kind)
	}
	return append(args, name, "--from-file="+key+"="+path, "--dry-run=client", "-o", "yaml"), nil
}

func applyNamespacedFileInNamespace(ctx context.Context, namespace, kind, name, key, path string) error {
	args, err := namespacedFileCreateArgs(namespace, kind, name, key, path)
	if err != nil {
		return err
	}
	raw, err := exec.CommandContext(ctx, "kubectl", args...).Output()
	if err != nil {
		return fmt.Errorf("agentfleet: render %s/%s: %w", kind, name, err)
	}
	apply := exec.CommandContext(ctx, "kubectl", "apply", "-f", "-")
	apply.Stdin = bytes.NewReader(raw)
	if output, err := apply.CombinedOutput(); err != nil {
		return fmt.Errorf("agentfleet: apply %s/%s: %w (%s)", kind, name, err, bytes.TrimSpace(output))
	}
	return nil
}

func (o *Orchestrator) applySimulator(ctx context.Context, scenario string) error {
	if o.datasetURI == "" {
		return errors.New("agentfleet: dataset artifact URI is not configured")
	}
	template, err := os.ReadFile(filepath.Join("test", "load", "agentfleet", "manifests", "simulator.yaml"))
	if err != nil {
		return err
	}
	var rendered strings.Builder
	for shard := 0; shard < 4; shard++ {
		text := strings.NewReplacer(
			"${RUN_ID}", o.opts.RunID, "${SHARD_INDEX}", fmt.Sprintf("%d", shard),
			"${SIMULATOR_IMAGE}", o.opts.SimulatorImage, "${SCENARIO}", scenario,
			"${DATASET_URI}", o.datasetURI, "${DATASET_FETCHER_IMAGE}", datasetFetcherImage,
		).Replace(string(template))
		rendered.WriteString(text)
	}
	apply := exec.CommandContext(ctx, "kubectl", "apply", "-f", "-")
	apply.Stdin = strings.NewReader(rendered.String())
	if output, err := apply.CombinedOutput(); err != nil {
		return fmt.Errorf("agentfleet: simulator apply failed: %w (%s)", err, bytes.TrimSpace(output))
	}
	for shard := 0; shard < 4; shard++ {
		name := fmt.Sprintf("%s-shard-%d", o.opts.RunID, shard)
		if err := exec.CommandContext(ctx, "kubectl", "--namespace", ExpectedNamespace, "rollout", "status", "deployment/"+name, "--timeout=3m").Run(); err != nil {
			directory := o.captureSimulatorDiagnostics(context.Background(), scenario, shard)
			return fmt.Errorf("agentfleet: simulator shard %d did not become ready (diagnostics: %s)", shard, directory)
		}
	}
	return nil
}

func (o *Orchestrator) runScenario(ctx context.Context, scenario Scenario) (result ScenarioResult, retErr error) {
	result = ScenarioResult{ID: scenario.ID, StartedAt: time.Now().UTC(), Verdict: "FAIL"}
	defer func() {
		if result.EndedAt.IsZero() {
			result.EndedAt = time.Now().UTC()
		}
		if retErr != nil {
			result.Violations = append(result.Violations, Violation{Field: "execution", Message: retErr.Error()})
		}
	}()
	restartBefore, err := observePodRestarts(ctx, o.runner(), o.opts.RunID)
	if err != nil {
		return result, err
	}
	if err := o.applySimulator(ctx, scenario.ID); err != nil {
		return result, err
	}
	before, err := CollectPostgresSnapshot(ctx, o.database)
	if err != nil {
		return result, err
	}
	metrics := ScenarioMetrics{}
	var api map[string]RouteMetrics
	switch scenario.ID {
	case "S1":
		api, metrics, err = o.runS1(ctx, scenario, &result)
	case "S2":
		api, metrics, err = o.runS2(ctx, scenario)
	case "S3":
		api, metrics, err = o.runS3(ctx, scenario)
	case "S4":
		metrics, err = o.runS4(ctx, scenario)
	}
	result.EndedAt = time.Now().UTC()
	result.Metrics = metrics
	result.Metrics.APIRead = api
	err = errors.Join(err, o.captureScenarioEvidence(ctx, &result, scenario.ID, before, restartBefore))
	if err != nil {
		return result, err
	}
	result.Violations = EvaluateScenario(scenario, result.Metrics)
	if len(result.Violations) == 0 {
		result.Verdict = "PASS"
	}
	return result, nil
}

func (o *Orchestrator) captureScenarioEvidence(ctx context.Context, result *ScenarioResult, scenario string, before PostgresSnapshot, restartBefore PodRestartSnapshot) error {
	var errs []error
	if err := o.recordK6Artifacts(result, scenario); err != nil {
		errs = append(errs, err)
	}
	after, err := CollectPostgresSnapshot(ctx, o.database)
	if err != nil {
		errs = append(errs, err)
	} else {
		delta, diffErr := DiffPostgres(ctx, o.database, before, after)
		if diffErr != nil {
			errs = append(errs, diffErr)
		} else {
			for name, value := range map[string]any{"postgres-before": before, "postgres-after": after, "postgres-delta": delta} {
				if err := o.recordEvidence(result, scenario, name, value); err != nil {
					errs = append(errs, err)
				}
			}
			result.Evidence["postgres-summary"] = fmt.Sprintf("walBytes=%.0f poolPressure=%.4f lockWaits=%d", delta.WALBytes, delta.PoolPressure, delta.LockWaits)
		}
	}
	restartAfter, restartErr := observePodRestarts(ctx, o.runner(), o.opts.RunID)
	if restartErr != nil {
		errs = append(errs, restartErr)
	} else {
		restartDelta, diffErr := diffPodRestarts(ctx, o.runner(), restartBefore, restartAfter)
		if diffErr != nil {
			errs = append(errs, diffErr)
		} else {
			result.Restarts = restartDelta
			result.Metrics.UnexpectedRestarts = restartDelta.Unexpected
			result.Metrics.OOMKilledRestarts = restartDelta.OOMKilled
			result.Metrics.PanicRestarts = restartDelta.Panics
			result.Metrics.RestartEvidenceComplete = restartDelta.Observed
			for name, value := range map[string]any{"restarts-before": restartBefore, "restarts-after": restartAfter, "restarts-delta": restartDelta} {
				if err := o.recordEvidence(result, scenario, name, value); err != nil {
					errs = append(errs, err)
				}
			}
		}
	}
	if err := o.collectPrometheusEvidence(ctx, scenario, result); err != nil {
		errs = append(errs, err)
	}
	var allSummaries []AgentSummary
	for shard := 0; shard < 4; shard++ {
		summaries, err := o.shardSummaries(shard)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		allSummaries = append(allSummaries, summaries...)
		if err := o.recordEvidence(result, scenario, fmt.Sprintf("agent-summaries-shard-%d", shard), summaries); err != nil {
			errs = append(errs, err)
		}
	}
	result.Metrics.TerminalAgentErrors = 0
	for _, summary := range allSummaries {
		if summary.RunError != "" {
			result.Metrics.TerminalAgentErrors++
		}
	}
	return errors.Join(errs...)
}

func (o *Orchestrator) runS1(ctx context.Context, scenario Scenario, result *ScenarioResult) (map[string]RouteMetrics, ScenarioMetrics, error) {
	var metrics ScenarioMetrics
	var api map[string]RouteMetrics
	requestedG0, requestedG1, err := o.armS1ClosedEpoch(ctx, scenario)
	if err != nil {
		return nil, metrics, err
	}
	var wg sync.WaitGroup
	runCtx, cancel := context.WithCancel(ctx)
	defer wg.Wait()
	defer cancel()
	errCh := make(chan error, 3)
	wg.Add(1)
	go func() {
		defer wg.Done()
		raw, err := RunK6(runCtx, o.runner(), "test/load/agentfleet/manifests/k6-testrun.yaml", o.opts.RunID+"-s1", "permissions-cache", scenario.DurationSeconds, filepath.Join(o.opts.ArtifactRoot, "raw"))
		if err == nil {
			api, err = apiReadMetrics(raw, "permissions-cache")
		}
		errCh <- err
	}()
	// One real extension invoke per agent every five minutes.
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	timer := time.NewTimer(49 * time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-ticker.C:
			if _, err := o.invokeAll(runCtx, o.clusterIDs()); err != nil {
				return nil, metrics, err
			}
		case <-timer.C:
			if err := o.runS1Overlay(runCtx); err != nil {
				return nil, metrics, err
			}
			wg.Wait()
			close(errCh)
			for err := range errCh {
				if err != nil {
					return nil, metrics, err
				}
			}
			if err := o.captureS1ClosedEpoch(runCtx, result, requestedG0, requestedG1); err != nil {
				return nil, metrics, err
			}
			metrics = o.simulatorMetrics()
			if len(o.results) > 0 && o.results[len(o.results)-1].ID == "S5" {
				overlayAPI := o.results[len(o.results)-1].Metrics.APIRead
				if overlayAPI == nil {
					overlayAPI = map[string]RouteMetrics{}
				}
				for route, routeMetrics := range api {
					overlayAPI[route] = routeMetrics
				}
				o.results[len(o.results)-1].Metrics.APIRead = overlayAPI
				o.results[len(o.results)-1].Violations = EvaluateScenario(ApprovedScenarios()[4], o.results[len(o.results)-1].Metrics)
				if len(o.results[len(o.results)-1].Violations) > 0 {
					o.results[len(o.results)-1].Verdict = "FAIL"
				}
			}
			return api, metrics, nil
		case <-ctx.Done():
			return nil, metrics, ctx.Err()
		}
	}
}

func (o *Orchestrator) runS1Overlay(ctx context.Context) (retErr error) {
	result := ScenarioResult{ID: "S5", StartedAt: time.Now().UTC(), Verdict: "FAIL"}
	defer func() {
		result.EndedAt = time.Now().UTC()
		if retErr != nil {
			result.Violations = append(result.Violations, Violation{Field: "execution", Message: retErr.Error()})
		}
		o.results = append(o.results, result)
	}()
	restartBefore, err := observePodRestarts(ctx, o.runner(), o.opts.RunID)
	if err != nil {
		return err
	}
	before, err := CollectPostgresSnapshot(ctx, o.database)
	if err != nil {
		return err
	}
	var wg sync.WaitGroup
	var apiMu sync.Mutex
	api := map[string]RouteMetrics{}
	errCh := make(chan error, 2)
	for _, scenario := range []string{"login-storm", "provisioning-outbox"} {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			duration := 300
			if name == "login-storm" {
				duration = 660
			}
			raw, err := RunK6(ctx, o.runner(), "test/load/agentfleet/manifests/k6-testrun.yaml", o.opts.RunID+"-s5", name, duration, filepath.Join(o.opts.ArtifactRoot, "raw"))
			if err != nil {
				errCh <- err
				return
			}
			read, err := apiReadMetrics(raw, name)
			if err == nil {
				apiMu.Lock()
				for route, metrics := range read {
					api[route] = metrics
				}
				apiMu.Unlock()
			}
			errCh <- err
		}(scenario)
	}
	wg.Wait()
	close(errCh)
	var errs []error
	for err := range errCh {
		if err != nil {
			errs = append(errs, err)
		}
	}
	result.Metrics = o.simulatorMetrics()
	result.Metrics.APIRead = api
	errs = append(errs, o.captureScenarioEvidence(ctx, &result, "S5", before, restartBefore))
	result.Violations = EvaluateScenario(ApprovedScenarios()[4], result.Metrics)
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if len(result.Violations) == 0 {
		result.Verdict = "PASS"
	}
	return nil
}

func (o *Orchestrator) runS2(ctx context.Context, scenario Scenario) (map[string]RouteMetrics, ScenarioMetrics, error) {
	runCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	var rawAPI map[string]RouteMetrics
	var apiErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		rawAPI, apiErr = RunK6(runCtx, o.runner(), "test/load/agentfleet/manifests/k6-testrun.yaml", o.opts.RunID+"-s2", "permissions-cache", scenario.DurationSeconds, filepath.Join(o.opts.ArtifactRoot, "raw"))
	}()
	selected := o.clusterIDs()[:scenario.ActiveSyncs]
	expected, err := o.forceResync(ctx, selected)
	if err != nil {
		return nil, ScenarioMetrics{}, err
	}
	if err := o.reconnect(ctx, selected); err != nil {
		return nil, ScenarioMetrics{}, err
	}
	samples, err := o.invokeAll(ctx, selected)
	if err != nil {
		return nil, ScenarioMetrics{}, err
	}
	resync, err := o.waitResync(ctx, expected, scenario.SyncTimeoutSeconds)
	if err != nil {
		return nil, ScenarioMetrics{}, err
	}
	wg.Wait()
	if apiErr != nil {
		return nil, ScenarioMetrics{}, apiErr
	}
	api, err := apiReadMetrics(rawAPI, "permissions-cache")
	if err != nil {
		return nil, ScenarioMetrics{}, err
	}
	metrics := o.simulatorMetrics()
	metrics.AckMS, metrics.ResyncMS = samples, resync
	return api, metrics, nil
}

func (o *Orchestrator) runS3(ctx context.Context, scenario Scenario) (map[string]RouteMetrics, ScenarioMetrics, error) {
	runCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	var rawAPI map[string]RouteMetrics
	var apiErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		rawAPI, apiErr = RunK6(runCtx, o.runner(), "test/load/agentfleet/manifests/k6-testrun.yaml", o.opts.RunID+"-s3", "permissions-cache", scenario.DurationSeconds, filepath.Join(o.opts.ArtifactRoot, "raw"))
	}()
	selected := o.clusterIDs()[:scenario.ChurnAgents]
	metrics := ScenarioMetrics{}
	var resync []float64
	for cycle := 0; cycle < scenario.ChurnCycles; cycle++ {
		expected, err := o.forceResync(ctx, selected)
		if err != nil {
			return nil, metrics, err
		}
		commands, err := o.redeliverAckedCommands(ctx, selected)
		metrics.DuplicateCommandsRedelivered += len(commands)
		metrics.LostCommands += len(commands)
		metrics.RedeliveredCommands = append(metrics.RedeliveredCommands, commands...)
		if err != nil {
			return nil, metrics, err
		}
		if err := o.reconnect(ctx, selected); err != nil {
			return nil, metrics, err
		}
		durations, err := o.waitResync(ctx, expected, scenario.SyncTimeoutSeconds)
		resync = append(resync, durations...)
		metrics.ResyncMS = resync
		if err != nil {
			return nil, metrics, err
		}
		acked, err := o.waitCommandAcks(ctx, commands, scenario.SyncTimeoutSeconds)
		metrics.SubsequentTerminalACKs += acked
		metrics.LostCommands -= acked
		for i := range metrics.RedeliveredCommands {
			for _, command := range commands {
				if metrics.RedeliveredCommands[i].CommandID == command.CommandID {
					metrics.RedeliveredCommands[i].TerminalACKAt = command.TerminalACKAt
				}
			}
		}
		if err != nil {
			return nil, metrics, err
		}
		if cycle+1 < scenario.ChurnCycles {
			select {
			case <-time.After(5 * time.Minute):
			case <-ctx.Done():
				return nil, metrics, ctx.Err()
			}
		}
	}
	wg.Wait()
	if apiErr != nil {
		return nil, metrics, apiErr
	}
	api, err := apiReadMetrics(rawAPI, "permissions-cache")
	if err != nil {
		return nil, metrics, err
	}
	observed := o.simulatorMetrics()
	observed.ResyncMS = resync
	observed.DuplicateCommandsRedelivered = metrics.DuplicateCommandsRedelivered
	observed.SubsequentTerminalACKs = metrics.SubsequentTerminalACKs
	observed.LostCommands = metrics.LostCommands
	observed.RedeliveredCommands = metrics.RedeliveredCommands
	return api, observed, nil
}

func (o *Orchestrator) runS4(ctx context.Context, scenario Scenario) (ScenarioMetrics, error) {
	selected := o.clusterIDs()
	for shard := 0; shard < 4; shard++ {
		name := fmt.Sprintf("%s-shard-%d", o.opts.RunID, shard)
		if err := exec.CommandContext(ctx, "kubectl", "--namespace", ExpectedNamespace, "scale", "deployment/"+name, "--replicas=0").Run(); err != nil {
			return ScenarioMetrics{}, err
		}
	}
	expected, err := o.forceResync(ctx, selected)
	if err != nil {
		return ScenarioMetrics{}, err
	}
	if err := exec.CommandContext(ctx, "kubectl", "--namespace", ExpectedNamespace, "rollout", "restart", "deployment/inari-server").Run(); err != nil {
		return ScenarioMetrics{}, err
	}
	if err := exec.CommandContext(ctx, "kubectl", "--namespace", ExpectedNamespace, "rollout", "status", "deployment/inari-server", "--timeout=3m").Run(); err != nil {
		return ScenarioMetrics{}, err
	}
	if err := o.applySimulator(ctx, "S4"); err != nil {
		return ScenarioMetrics{}, err
	}
	connections, err := o.waitConnections(ctx, selected, scenario.StreamStartSeconds)
	if err != nil {
		return ScenarioMetrics{}, err
	}
	resync, err := o.waitResync(ctx, expected, scenario.FleetResyncSeconds)
	if err != nil {
		return ScenarioMetrics{}, err
	}
	metrics := o.simulatorMetrics()
	metrics.StreamStartMS, metrics.ResyncMS = connections, resync
	return metrics, nil
}

func (o *Orchestrator) clusterIDs() []string {
	out := make([]string, 0, len(o.fixture.Clusters))
	for _, cluster := range o.fixture.Clusters {
		out = append(out, cluster.ID)
	}
	return out
}

func (o *Orchestrator) invokeAll(ctx context.Context, clusters []string) ([]float64, error) {
	invoker := &ExtensionInvoker{
		Endpoint: "https://" + ExpectedAgentIngress, TokenURL: o.opts.Keycloak.BaseURL + "/realms/" + o.opts.Keycloak.Realm + "/protocol/openid-connect/token",
		OrgID: o.opts.OrgID, ClientID: o.fixture.Extension.ClientID, ClientSecret: o.extensionSecret,
	}
	if invoker.ClientSecret == "" {
		return nil, errors.New("agentfleet: extension secret is unavailable")
	}
	samples := make(chan CommandSample, len(clusters))
	errCh := make(chan error, len(clusters))
	var wg sync.WaitGroup
	for _, clusterID := range clusters {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sample, err := invoker.Invoke(ctx, clusterID)
			if err != nil {
				errCh <- err
				return
			}
			samples <- sample
		}()
	}
	wg.Wait()
	close(samples)
	close(errCh)
	for err := range errCh {
		if err != nil {
			return nil, err
		}
	}
	out := make([]float64, 0, len(clusters))
	for sample := range samples {
		out = append(out, sample.LatencyMS)
	}
	return out, nil
}

func (o *Orchestrator) forceResync(ctx context.Context, clusters []string) (map[string]string, error) {
	expected := map[string]string{}
	for _, clusterID := range clusters {
		var checksum string
		if err := o.database.Pool.QueryRow(ctx, `SELECT capability_checksum FROM clusters WHERE id = $1`, clusterID).Scan(&checksum); err != nil {
			return nil, err
		}
		expected[clusterID] = checksum
		if _, err := o.database.Pool.Exec(ctx, `UPDATE clusters SET capability_checksum = 'agentfleet-resync-required' WHERE id = $1`, clusterID); err != nil {
			return nil, err
		}
	}
	return expected, nil
}

func (o *Orchestrator) waitResync(ctx context.Context, expected map[string]string, timeoutSeconds int) ([]float64, error) {
	start := time.Now()
	pending := map[string]time.Time{}
	for clusterID := range expected {
		pending[clusterID] = start
	}
	var durations []float64
	for len(pending) > 0 {
		clusterIDs := make([]string, 0, len(pending))
		for clusterID := range pending {
			clusterIDs = append(clusterIDs, clusterID)
		}
		sort.Strings(clusterIDs)
		rows, err := o.database.Pool.Query(ctx, `SELECT id, capability_checksum FROM clusters WHERE id = ANY($1::text[])`, clusterIDs)
		if err != nil {
			return durations, err
		}
		for rows.Next() {
			var clusterID, checksum string
			if err := rows.Scan(&clusterID, &checksum); err != nil {
				rows.Close()
				return durations, err
			}
			started, ok := pending[clusterID]
			if ok && checksum == expected[clusterID] {
				durations = append(durations, float64(time.Since(started))/float64(time.Millisecond))
				delete(pending, clusterID)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return durations, err
		}
		if time.Since(start) > time.Duration(timeoutSeconds)*time.Second {
			path := o.captureResyncDiagnostics(pending, expected)
			return durations, fmt.Errorf("agentfleet: %d resyncs exceeded %ds (diagnostics: %s)", len(pending), timeoutSeconds, path)
		}
		select {
		case <-time.After(250 * time.Millisecond):
		case <-ctx.Done():
			return durations, ctx.Err()
		}
	}
	return durations, nil
}

func (o *Orchestrator) redeliverAckedCommands(ctx context.Context, clusters []string) ([]RedeliveredCommand, error) {
	commands := make([]RedeliveredCommand, 0, len(clusters))
	for _, clusterID := range clusters {
		var commandID string
		var redeliveredAt time.Time
		err := o.database.Pool.QueryRow(ctx, `UPDATE agent_commands SET status = 'pending', updated_at = now()
			WHERE id = (SELECT id FROM agent_commands WHERE cluster_id = $1 AND status = 'acked' ORDER BY updated_at DESC LIMIT 1) AND status = 'acked'
			RETURNING id, updated_at`, clusterID).Scan(&commandID, &redeliveredAt)
		if err != nil {
			return commands, fmt.Errorf("agentfleet: redeliver an actual ACKed command for %s: %w", clusterID, err)
		}
		commands = append(commands, RedeliveredCommand{ClusterID: clusterID, CommandID: commandID, RedeliveredAt: redeliveredAt})
	}
	return commands, nil
}

func (o *Orchestrator) waitCommandAcks(ctx context.Context, commands []RedeliveredCommand, timeoutSeconds int) (int, error) {
	pending := make(map[string]RedeliveredCommand, len(commands))
	for _, command := range commands {
		if _, exists := pending[command.CommandID]; exists {
			return 0, fmt.Errorf("agentfleet: duplicate redelivery command ID %q", command.CommandID)
		}
		pending[command.CommandID] = command
	}
	start := time.Now()
	acked := 0
	for len(pending) > 0 {
		ids := make([]string, 0, len(pending))
		for id := range pending {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		rows, err := o.database.Pool.Query(ctx, `SELECT id, status, updated_at FROM agent_commands WHERE id = ANY($1::text[])`, ids)
		if err != nil {
			return acked, err
		}
		var terminalErr error
		for rows.Next() {
			var id, status string
			var updatedAt time.Time
			if err := rows.Scan(&id, &status, &updatedAt); err != nil {
				terminalErr = err
				break
			}
			command, ok := pending[id]
			if !ok {
				continue
			}
			if status == "nacked" {
				terminalErr = fmt.Errorf("agentfleet: redelivered command %s reached NACK", id)
				break
			}
			if status == "acked" && updatedAt.After(command.RedeliveredAt) {
				acked++
				for i := range commands {
					if commands[i].CommandID == id {
						commands[i].TerminalACKAt = updatedAt
					}
				}
				delete(pending, id)
			}
		}
		rows.Close()
		if terminalErr != nil {
			return acked, terminalErr
		}
		if err := rows.Err(); err != nil {
			return acked, err
		}
		if time.Since(start) > time.Duration(timeoutSeconds)*time.Second {
			return acked, fmt.Errorf("agentfleet: %d redelivered commands lacked a fresh terminal ACK after %ds", len(pending), timeoutSeconds)
		}
		select {
		case <-time.After(100 * time.Millisecond):
		case <-ctx.Done():
			return acked, ctx.Err()
		}
	}
	return acked, nil
}

func (o *Orchestrator) reconnect(ctx context.Context, clusters []string) error {
	// The control listener validates every ID against its assigned shard.
	return o.control(ctx, "/reconnect", clusters)
}

func (o *Orchestrator) control(ctx context.Context, path string, clusters []string) error {
	for shard := 0; shard < 4; shard++ {
		var selected []string
		start, end := shard*len(o.fixture.Clusters)/4, (shard+1)*len(o.fixture.Clusters)/4
		assigned := map[string]bool{}
		for _, cluster := range o.fixture.Clusters[start:end] {
			assigned[cluster.ID] = true
		}
		for _, id := range clusters {
			if assigned[id] {
				selected = append(selected, id)
			}
		}
		if len(selected) == 0 {
			continue
		}
		if err := o.controlShard(ctx, shard, path, selected); err != nil {
			return err
		}
	}
	return nil
}

func (o *Orchestrator) controlShard(ctx context.Context, shard int, path string, clusters []string) error {
	name := fmt.Sprintf("%s-shard-%d", o.opts.RunID, shard)
	portCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	port := exec.CommandContext(portCtx, "kubectl", "--namespace", ExpectedNamespace, "port-forward", "deployment/"+name, fmt.Sprintf("%d:8080", 18100+shard))
	if err := port.Start(); err != nil {
		return err
	}
	defer func() { _ = port.Process.Kill(); _, _ = port.Process.Wait() }()
	time.Sleep(time.Second)
	token, err := os.ReadFile(o.opts.Canary.ControlTokenFile)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]any{"clusterIds": clusters})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d%s", 18100+shard, path), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("agentfleet: shard %d control returned HTTP %d", shard, resp.StatusCode)
	}
	return nil
}

func (o *Orchestrator) simulatorMetrics() ScenarioMetrics {
	var out ScenarioMetrics
	for shard := 0; shard < 4; shard++ {
		summaries, err := o.shardSummaries(shard)
		if err != nil {
			out.UnexpectedDrops++
			continue
		}
		for _, summary := range summaries {
			out.UnexpectedDrops += summary.UnexpectedDrops
			out.PlannedRotations += summary.PlannedRotations
			out.RotationReconnectMS = append(out.RotationReconnectMS, summary.ReconnectMillis...)
			out.DuplicateEffects += summary.DuplicateEffects
			if summary.RunError != "" {
				out.TerminalAgentErrors++
			}
			out.SendQueueOverflows += summary.SendErrors
			out.FreshTokens += summary.FreshTokens
			out.TokenFailures += summary.TokenFailures
			out.TokenLatencyMS = append(out.TokenLatencyMS, summary.TokenLatencyMillis...)
		}
	}
	out.TokenAttempts = out.FreshTokens + out.TokenFailures
	return out
}

func (o *Orchestrator) shardSummaries(shard int) ([]AgentSummary, error) {
	name := fmt.Sprintf("%s-shard-%d", o.opts.RunID, shard)
	portCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	port := exec.CommandContext(portCtx, "kubectl", "--namespace", ExpectedNamespace, "port-forward", "deployment/"+name, fmt.Sprintf("%d:8080", 18200+shard))
	if err := port.Start(); err != nil {
		return nil, err
	}
	defer func() { _ = port.Process.Kill(); _, _ = port.Process.Wait() }()
	time.Sleep(time.Second)
	token, err := os.ReadFile(o.opts.Canary.ControlTokenFile)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/summary", 18200+shard), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("agentfleet: summary shard %d returned HTTP %d", shard, resp.StatusCode)
	}
	var body struct {
		Agents []AgentSummary `json:"agents"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, err
	}
	return body.Agents, nil
}

func (o *Orchestrator) waitConnections(ctx context.Context, clusters []string, timeoutSeconds int) ([]float64, error) {
	start := time.Now()
	seen := map[string]bool{}
	for len(seen) < len(clusters) {
		for shard := 0; shard < 4; shard++ {
			summaries, err := o.shardSummaries(shard)
			if err != nil {
				return nil, err
			}
			for _, summary := range summaries {
				if summary.Connections > 0 {
					seen[summary.ClusterID] = true
				}
			}
		}
		if time.Since(start) > time.Duration(timeoutSeconds)*time.Second {
			return nil, fmt.Errorf("agentfleet: stream establishment exceeded %ds", timeoutSeconds)
		}
		time.Sleep(250 * time.Millisecond)
	}
	out := make([]float64, len(clusters))
	for i := range out {
		out[i] = float64(time.Since(start)) / float64(time.Millisecond)
	}
	return out, nil
}

func (o *Orchestrator) manifest() RunManifest {
	manifest := RunManifest{
		SchemaVersion: "v1", RunID: o.opts.RunID, Mode: o.mode,
		BaselineSHA: o.opts.Preflight.BaselineSHA, BaselineImageDigest: o.opts.Preflight.BaselineImageDigest,
		HarnessSHAs: o.opts.HarnessSHAs, IndependentTenantClusters: false,
		ProtocolIdentities: 100, Shape: o.shape, ExternalArtifacts: o.artifacts,
	}
	if o.mode == "candidate" || o.mode == "diagnostic-200" {
		manifest.BaselineSHA = ""
		manifest.BaselineImageDigest = ""
		manifest.TargetSHA = o.opts.Preflight.TargetSHA
		manifest.TargetImageDigest = o.opts.Preflight.TargetImageDigest
		manifest.BaselineRunID = o.opts.BaselineRunID
		manifest.BaselineManifestSHA256 = o.opts.BaselineManifestSHA256
	}
	if o.events2xReport != nil {
		manifest.Events2x = o.events2xReport
	}
	if o.fixture != nil {
		manifest.ProtocolIdentities = len(o.fixture.Dataset.Agents)
	}
	return manifest
}

func (o *Orchestrator) writeManifest(manifest RunManifest) error {
	return WriteRunManifest(filepath.Join(o.opts.ArtifactRoot, "evidence", "v1", o.opts.RunID, "manifest.json"), manifest, nil)
}

func (o *Orchestrator) cleanup(ctx context.Context) CleanupEvidence {
	if o.cleanupDone {
		return o.cleanupResult
	}
	o.cleanupResult = o.performCleanup(ctx)
	o.cleanupDone = true
	return o.cleanupResult
}

func (o *Orchestrator) performCleanup(ctx context.Context) CleanupEvidence {
	evidence := CleanupEvidence{GeneratorsStopped: true}
	if o.fixture == nil {
		evidence.Residuals = append(evidence.Residuals, "fixture metadata unavailable")
		if err := o.runApprovedCommand(ctx, o.opts.ResumeResetCommand); err != nil {
			evidence.Residuals = append(evidence.Residuals, "reset resume command failed")
		}
		o.verifyRestoration(ctx, &evidence)
		_, healthErr := o.runner().Run(ctx, "kubectl", "--namespace", ExpectedNamespace, "rollout", "status", "deployment/inari-server", "--timeout=3m")
		evidence.FinalHealth = healthErr == nil
		return evidence
	}
	for _, resource := range []string{"deployment", "testrun", "secret", "configmap"} {
		if err := exec.CommandContext(ctx, "kubectl", "--namespace", ExpectedNamespace, "delete", resource, "-l", "agentfleet/run-id="+o.opts.RunID, "--ignore-not-found").Run(); err != nil {
			evidence.GeneratorsStopped = false
		}
	}
	for shard := 0; shard < 4; shard++ {
		if err := exec.CommandContext(ctx, "kubectl", "--namespace", ExpectedNamespace, "delete", "secret", fmt.Sprintf("agentfleet-identities-%d", shard), "--ignore-not-found").Run(); err != nil {
			evidence.GeneratorsStopped = false
		}
	}
	for _, resource := range []string{"secret/agentfleet-control", "secret/agentfleet-dataset", "configmap/agentfleet-dataset"} {
		if err := exec.CommandContext(ctx, "kubectl", "--namespace", ExpectedNamespace, "delete", resource, "--ignore-not-found").Run(); err != nil {
			evidence.GeneratorsStopped = false
		}
	}
	keycloak := NewKeycloakManager(o.opts.Keycloak)
	evidence.IdentitiesDeleted = true
	for _, cluster := range o.fixture.Clusters {
		if err := keycloak.DeleteClient(ctx, cluster.KeycloakClientID); err != nil {
			evidence.IdentitiesDeleted = false
		}
	}
	if err := keycloak.DeleteClient(ctx, o.fixture.Extension.ClientID); err != nil {
		evidence.IdentitiesDeleted = false
	}
	evidence.TuplesDeleted = o.opts.OpenFGA.Write(ctx, ParentAssignments(o.fixture), true) == nil
	evidence.FixturesDeleted = o.database != nil && DeleteFixture(ctx, o.database, o.fixture) == nil
	if err := o.runApprovedCommand(ctx, o.opts.ResumeResetCommand); err != nil {
		evidence.Residuals = append(evidence.Residuals, "reset resume command failed")
	}
	o.verifyRestoration(ctx, &evidence)
	_, healthErr := o.runner().Run(ctx, "kubectl", "--namespace", ExpectedNamespace, "rollout", "status", "deployment/inari-server", "--timeout=3m")
	evidence.FinalHealth = healthErr == nil
	if o.opts.JanitorCommand == "" || o.runApprovedCommand(ctx, o.opts.JanitorCommand) != nil {
		evidence.Residuals = append(evidence.Residuals, "janitor/decommission cleanup failed")
	}
	residual, err := exec.CommandContext(ctx, "kubectl", "--namespace", ExpectedNamespace, "get", "all,secret,configmap,testrun", "-l", "agentfleet/run-id="+o.opts.RunID, "-o", "name").Output()
	if err != nil {
		evidence.Residuals = append(evidence.Residuals, "residual-resource query failed")
	} else if text := strings.TrimSpace(string(residual)); text != "" {
		evidence.Residuals = append(evidence.Residuals, strings.Split(text, "\n")...)
	}
	for _, resource := range []string{"secret/agentfleet-control", "secret/agentfleet-dataset", "configmap/agentfleet-dataset"} {
		if err := exec.CommandContext(ctx, "kubectl", "--namespace", ExpectedNamespace, "get", resource, "-o", "name").Run(); err == nil {
			evidence.Residuals = append(evidence.Residuals, resource)
		}
	}
	for shard := 0; shard < 4; shard++ {
		resource := fmt.Sprintf("secret/agentfleet-identities-%d", shard)
		if err := exec.CommandContext(ctx, "kubectl", "--namespace", ExpectedNamespace, "get", resource, "-o", "name").Run(); err == nil {
			evidence.Residuals = append(evidence.Residuals, resource)
		}
	}
	return evidence
}

// AgentSummary mirrors the simulator's sanitized JSON.
type AgentSummary struct {
	ClusterID          string           `json:"clusterId"`
	Messages           map[string]int64 `json:"messages"`
	Bytes              map[string]int64 `json:"bytes"`
	Connections        int              `json:"connections"`
	PlannedRotations   int              `json:"plannedRotations"`
	UnexpectedDrops    int              `json:"unexpectedDrops"`
	ReconnectMillis    []float64        `json:"reconnectMillis,omitempty"`
	FreshTokens        int              `json:"freshTokens"`
	TokenFailures      int              `json:"tokenFailures"`
	TokenLatencyMillis []float64        `json:"tokenLatencyMillis,omitempty"`
	SendErrors         int              `json:"sendErrors"`
	CommandEffects     int              `json:"commandEffects"`
	UniqueCommands     int              `json:"uniqueCommands"`
	DuplicateEffects   int              `json:"duplicateEffects"`
	RunError           string           `json:"runError,omitempty"`
}
