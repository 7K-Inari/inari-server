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
	Preflight           PreflightConfig
	RunID               string
	OrgID               string
	ArtifactRoot        string
	ShapePath           string
	DSN                 string
	Keycloak            KeycloakConfig
	OpenFGA             TupleWriter
	Prometheus          *PrometheusClient
	Canary              CanaryOptions
	SimulatorImage      string
	HarnessSHAs         map[string]string
	Runner              CommandRunner
	BackupCommand       string
	SuspendResetCommand string
	ResumeResetCommand  string
	JanitorCommand      string
}

type Orchestrator struct {
	opts            LiveOptions
	fixture         *FleetFixture
	database        *db.DB
	shape           ShapeSummary
	results         []ScenarioResult
	extensionSecret string
}

func (o *Orchestrator) RunBaseline(ctx context.Context) error {
	if err := o.validate(); err != nil {
		return err
	}
	if err := RunPreflight(ctx, o.opts.Preflight, o.runner()); err != nil {
		return err
	}
	if err := o.runApprovedCommand(ctx, o.opts.BackupCommand); err != nil {
		return err
	}
	if err := o.runApprovedCommand(ctx, o.opts.SuspendResetCommand); err != nil {
		return err
	}
	defer func() { _ = o.runApprovedCommand(context.Background(), o.opts.ResumeResetCommand) }()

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
	if o.shape.Source == "" {
		o.shape = summarizeCapturedShape(shape)
	}
	fixture, err := GenerateFleet(shape, o.opts.RunID, o.opts.OrgID)
	if err != nil {
		return err
	}
	o.fixture = fixture
	if err := o.setup(ctx); err != nil {
		evidence := o.cleanup(context.Background())
		if !evidence.Complete() {
			return errors.Join(err, errors.New("agentfleet: partial setup cleanup/restoration is incomplete"))
		}
		return err
	}
	defer func() { _ = o.cleanup(context.Background()) }()

	manifest := o.manifest()
	for _, scenario := range ApprovedScenarios() {
		if scenario.ID == "S5" {
			continue // S5 is measured as the final 11-minute S1 overlay.
		}
		result, err := o.runScenario(ctx, scenario)
		o.results = append(o.results, result)
		if err != nil {
			manifest.Scenarios = o.results
			manifest.Cleanup = o.cleanup(context.Background())
			_ = o.writeManifest(manifest)
			return err
		}
	}
	order := map[string]int{"S1": 1, "S2": 2, "S3": 3, "S4": 4, "S5": 5}
	sort.Slice(o.results, func(i, j int) bool { return order[o.results[i].ID] < order[o.results[j].ID] })
	manifest.Scenarios = o.results
	manifest.Cleanup = o.cleanup(context.Background())
	if !manifest.Cleanup.Complete() {
		_ = o.writeManifest(manifest)
		return errors.New("agentfleet: cleanup/restoration is incomplete")
	}
	return o.writeManifest(manifest)
}

func (o *Orchestrator) validate() error {
	if err := ValidatePreflight(o.opts.Preflight); err != nil {
		return err
	}
	if o.opts.RunID == "" || o.opts.OrgID == "" || o.opts.ArtifactRoot == "" || o.opts.DSN == "" || o.opts.SimulatorImage == "" {
		return errors.New("agentfleet: run ID, org, artifact root, DSN and simulator image are required")
	}
	if o.opts.BackupCommand == "" || o.opts.SuspendResetCommand == "" || o.opts.ResumeResetCommand == "" || o.opts.JanitorCommand == "" {
		return errors.New("agentfleet: approved backup/reset/janitor commands are required")
	}
	if o.opts.HarnessSHAs["inari-agent"] == "" || o.opts.HarnessSHAs["inari-server"] == "" {
		return errors.New("agentfleet: exact agent/server harness SHAs are required")
	}
	return nil
}

func (o *Orchestrator) runner() CommandRunner {
	if o.opts.Runner != nil {
		return o.opts.Runner
	}
	return ExecRunner{}
}

func (o *Orchestrator) runApprovedCommand(ctx context.Context, path string) error {
	if path == "" {
		return errors.New("agentfleet: approved command path is empty")
	}
	if _, err := exec.CommandContext(ctx, path).CombinedOutput(); err != nil {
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
	if err := applyNamespacedFile(ctx, "configmap", "agentfleet-dataset", "dataset.json", datasetPath); err != nil {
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

func applyNamespacedFileInNamespace(ctx context.Context, namespace, kind, name, key, path string) error {
	args := []string{"--namespace", namespace, "create", kind, name, "--from-file=" + key + "=" + path, "--dry-run=client", "-o", "yaml"}
	raw, err := exec.CommandContext(ctx, "kubectl", args...).Output()
	if err != nil {
		return err
	}
	apply := exec.CommandContext(ctx, "kubectl", "apply", "-f", "-")
	apply.Stdin = bytes.NewReader(raw)
	if output, err := apply.CombinedOutput(); err != nil {
		return fmt.Errorf("agentfleet: apply %s/%s: %w (%s)", kind, name, err, bytes.TrimSpace(output))
	}
	return nil
}

func (o *Orchestrator) applySimulator(ctx context.Context, scenario string) error {
	template, err := os.ReadFile(filepath.Join("test", "load", "agentfleet", "manifests", "simulator.yaml"))
	if err != nil {
		return err
	}
	var rendered strings.Builder
	for shard := 0; shard < 4; shard++ {
		text := strings.NewReplacer(
			"${RUN_ID}", o.opts.RunID, "${SHARD_INDEX}", fmt.Sprintf("%d", shard),
			"${SIMULATOR_IMAGE}", o.opts.SimulatorImage, "${SCENARIO}", scenario,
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
			return fmt.Errorf("agentfleet: simulator shard %d did not become ready", shard)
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
		api, metrics, err = o.runS1(ctx, scenario)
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
	if err != nil {
		return result, err
	}
	after, err := CollectPostgresSnapshot(ctx, o.database)
	if err != nil {
		return result, err
	}
	delta, err := DiffPostgres(ctx, o.database, before, after)
	if err != nil {
		return result, err
	}
	result.Evidence = map[string]string{"postgres": fmt.Sprintf("walBytes=%.0f poolPressure=%.4f", delta.WALBytes, delta.PoolPressure)}
	result.Violations = EvaluateScenario(scenario, result.Metrics)
	if len(result.Violations) == 0 {
		result.Verdict = "PASS"
	}
	return result, nil
}

func (o *Orchestrator) runS1(ctx context.Context, scenario Scenario) (map[string]RouteMetrics, ScenarioMetrics, error) {
	var metrics ScenarioMetrics
	var api map[string]RouteMetrics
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

func (o *Orchestrator) runS1Overlay(ctx context.Context) error {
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
	for err := range errCh {
		if err != nil {
			return err
		}
	}
	result := ScenarioResult{ID: "S5", StartedAt: time.Now().Add(-11 * time.Minute).UTC(), EndedAt: time.Now().UTC(), Verdict: "PASS"}
	metrics := o.simulatorMetrics()
	metrics.APIRead = api
	metrics.OpenFGACheckP99MS, metrics.OpenFGAListP99MS = o.openFGAP99(ctx)
	result.Metrics = metrics
	result.Violations = EvaluateScenario(ApprovedScenarios()[4], metrics)
	if len(result.Violations) > 0 {
		result.Verdict = "FAIL"
	}
	o.results = append(o.results, result)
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
	var resync []float64
	for cycle := 0; cycle < scenario.ChurnCycles; cycle++ {
		expected, err := o.forceResync(ctx, selected)
		if err != nil {
			return nil, ScenarioMetrics{}, err
		}
		if err := o.redeliverAckedCommands(ctx, selected); err != nil {
			return nil, ScenarioMetrics{}, err
		}
		if err := o.reconnect(ctx, selected); err != nil {
			return nil, ScenarioMetrics{}, err
		}
		durations, err := o.waitResync(ctx, expected, scenario.SyncTimeoutSeconds)
		if err != nil {
			return nil, ScenarioMetrics{}, err
		}
		resync = append(resync, durations...)
		if cycle+1 < scenario.ChurnCycles {
			select {
			case <-time.After(5 * time.Minute):
			case <-ctx.Done():
				return nil, ScenarioMetrics{}, ctx.Err()
			}
		}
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
	metrics.ResyncMS = resync
	return api, metrics, nil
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
		Endpoint: "https://" + ExpectedIngress, TokenURL: o.opts.Keycloak.BaseURL + "/realms/" + o.opts.Keycloak.Realm + "/protocol/openid-connect/token",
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
			return durations, fmt.Errorf("agentfleet: %d resyncs exceeded %ds", len(pending), timeoutSeconds)
		}
		select {
		case <-time.After(250 * time.Millisecond):
		case <-ctx.Done():
			return durations, ctx.Err()
		}
	}
	return durations, nil
}

func (o *Orchestrator) redeliverAckedCommands(ctx context.Context, clusters []string) error {
	for _, clusterID := range clusters {
		_, err := o.database.Pool.Exec(ctx, `UPDATE agent_commands SET status = 'pending', updated_at = now()
			WHERE id = (SELECT id FROM agent_commands WHERE cluster_id = $1 AND status = 'acked' ORDER BY updated_at DESC LIMIT 1)`, clusterID)
		if err != nil {
			return err
		}
	}
	return nil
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

func (o *Orchestrator) openFGAP99(ctx context.Context) (float64, float64) {
	if o.opts.Prometheus == nil {
		return 0, 0
	}
	query := func(method string) float64 {
		raw, err := o.opts.Prometheus.Query(ctx, `histogram_quantile(0.99, sum(rate(grpc_server_handling_seconds{grpc_method="`+method+`"}[5m])) by (le))`)
		if err != nil {
			return 0
		}
		var body struct {
			Result []struct {
				Value [2]any `json:"value"`
			} `json:"result"`
		}
		if json.Unmarshal(raw, &body) != nil || len(body.Result) == 0 {
			return 0
		}
		text, _ := body.Result[0].Value[1].(string)
		value, _ := time.ParseDuration(text + "s")
		return float64(value) / float64(time.Millisecond)
	}
	return query("Check"), query("ListObjects")
}

func (o *Orchestrator) manifest() RunManifest {
	return RunManifest{
		SchemaVersion: "v1", RunID: o.opts.RunID, Mode: "pre-cleanup-baseline",
		BaselineSHA: o.opts.Preflight.BaselineSHA, BaselineImageDigest: o.opts.Preflight.BaselineImageDigest,
		HarnessSHAs: o.opts.HarnessSHAs, IndependentTenantClusters: false,
		ProtocolIdentities: 100, Shape: o.shape,
	}
}

func (o *Orchestrator) writeManifest(manifest RunManifest) error {
	return WriteRunManifest(filepath.Join(o.opts.ArtifactRoot, "evidence", "v1", o.opts.RunID, "manifest.json"), manifest, nil)
}

func (o *Orchestrator) cleanup(ctx context.Context) CleanupEvidence {
	evidence := CleanupEvidence{GeneratorsStopped: true, ReplicasRestored: true, NodesRestored: true}
	if o.fixture == nil {
		evidence.Residuals = append(evidence.Residuals, "fixture metadata unavailable")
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
	for _, resource := range []string{"secret/agentfleet-control", "configmap/agentfleet-dataset"} {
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
	evidence.ResetRestored = o.runApprovedCommand(ctx, o.opts.ResumeResetCommand) == nil
	evidence.FinalHealth = exec.CommandContext(ctx, "kubectl", "--namespace", ExpectedNamespace, "rollout", "status", "deployment/inari-server", "--timeout=3m").Run() == nil
	if o.opts.JanitorCommand == "" || o.runApprovedCommand(ctx, o.opts.JanitorCommand) != nil {
		evidence.Residuals = append(evidence.Residuals, "janitor/decommission cleanup failed")
	}
	residual, err := exec.CommandContext(ctx, "kubectl", "--namespace", ExpectedNamespace, "get", "all,secret,configmap,testrun", "-l", "agentfleet/run-id="+o.opts.RunID, "-o", "name").Output()
	if err != nil {
		evidence.Residuals = append(evidence.Residuals, "residual-resource query failed")
	} else if text := strings.TrimSpace(string(residual)); text != "" {
		evidence.Residuals = append(evidence.Residuals, strings.Split(text, "\n")...)
	}
	for _, resource := range []string{"secret/agentfleet-control", "configmap/agentfleet-dataset"} {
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
}
