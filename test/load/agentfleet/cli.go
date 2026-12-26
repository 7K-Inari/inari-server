package agentfleet

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/7K-Inari/inari-server/internal/db"
)

func RunCLI(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("agentfleet-server: validate, preflight, baseline, candidate, diagnostic, disruption, authz-matrix or cleanup required")
	}
	switch args[0] {
	case "validate":
		return validateCLI(args[1:])
	case "preflight":
		cfg, err := parsePreflightFlags(args[1:])
		if err != nil {
			return err
		}
		if err := RunPreflight(ctx, cfg, ExecRunner{}); err != nil {
			return err
		}
		fmt.Println(`{"status":"PASS"}`)
		return nil
	case "baseline", "candidate", "diagnostic", "disruption", "authz-matrix", "cleanup":
		return liveCLI(ctx, args[0], args[1:])
	default:
		return fmt.Errorf("agentfleet-server: unsupported command %q", args[0])
	}
}

func validateCLI(args []string) error {
	flags := flag.NewFlagSet("validate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var shapePath, runID, orgID, profileName string
	flags.StringVar(&shapePath, "shape", "", "captured real-agent shape")
	flags.StringVar(&runID, "run-id", "", "run ID")
	flags.StringVar(&orgID, "org-id", "", "organization ID")
	flags.StringVar(&profileName, "profile", "release", "release or 200")
	if err := flags.Parse(args); err != nil {
		return err
	}
	profile := DatasetProfileRelease
	switch profileName {
	case "", "release":
	case "200", string(DatasetProfileDiagnostic200):
		profile = DatasetProfileDiagnostic200
	default:
		return fmt.Errorf("agentfleet: unsupported validation profile %q", profileName)
	}
	shape, err := LoadCapturedShape(shapePath)
	if err != nil {
		return err
	}
	fixture, err := GenerateFleetForProfile(shape, runID, orgID, profile)
	if err != nil {
		return err
	}
	raw, err := SanitizeArtifact(fixture.Dataset, nil)
	if err != nil {
		return err
	}
	fmt.Println(string(raw))
	return nil
}

func parsePreflightFlags(args []string) (PreflightConfig, error) {
	var cfg PreflightConfig
	flags := flag.NewFlagSet("preflight", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&cfg.ExpectedContext, "expected-context", "", "expected disposable context")
	flags.StringVar(&cfg.ExpectedNamespace, "namespace", ExpectedNamespace, "expected namespace")
	flags.StringVar(&cfg.ExpectedIngress, "ingress", ExpectedIngress, "expected ingress")
	flags.StringVar(&cfg.BaselineSHA, "baseline-sha", "", "pre-cleanup source SHA")
	flags.StringVar(&cfg.BaselineImageDigest, "baseline-image-digest", "", "deployed baseline digest")
	flags.BoolVar(&cfg.CapacityApproved, "capacity-approved", false, "100-agent capacity proven")
	flags.BoolVar(&cfg.PgStatStatements, "pg-stat-statements", false, "pg_stat_statements proven")
	flags.BoolVar(&cfg.NativeOpenFGAMetrics, "native-openfga-metrics", false, "native Check/ListObjects metrics proven")
	flags.BoolVar(&cfg.PrometheusCNPG, "prometheus-cnpg", false, "Prometheus/CNPG metrics proven")
	flags.BoolVar(&cfg.ResetOwnerApproved, "reset-owner-approved", false, "reset owner approved suspend/resume")
	flags.BoolVar(&cfg.BackupVerified, "backup-verified", false, "readable backup proven")
	flags.BoolVar(&cfg.JanitorOwnerApproved, "janitor-owner-approved", false, "janitor/decommission owner approved")
	flags.BoolVar(&cfg.NoCompetingLoad, "no-competing-load", false, "no competing load")
	flags.BoolVar(&cfg.TokenTTLProven, "token-ttl-proven", false, "planned rotations fit S1")
	flags.BoolVar(&cfg.BruteForceOff, "brute-force-off", false, "Keycloak brute force off")
	if err := flags.Parse(args); err != nil {
		return PreflightConfig{}, err
	}
	return cfg, nil
}

func liveCLI(ctx context.Context, command string, args []string) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var execute bool
	var runID, orgID, shapePath, baselineManifest, profileName, caseName, serverPodA, serverPodB, closedEpochEvidence string
	flags.BoolVar(&execute, "execute", false, "explicit live execution")
	flags.StringVar(&runID, "run-id", "", "run ID")
	flags.StringVar(&orgID, "org-id", "", "organization ID")
	flags.StringVar(&shapePath, "shape", "", "captured real-agent shape")
	flags.StringVar(&baselineManifest, "baseline-manifest", "", "candidate baseline manifest")
	flags.StringVar(&profileName, "profile", "", "diagnostic profile")
	flags.StringVar(&caseName, "case", "", "disruption case")
	flags.StringVar(&serverPodA, "server-pod-a", "", "explicitly selected server pod A")
	flags.StringVar(&serverPodB, "server-pod-b", "", "explicitly selected server pod B")
	flags.StringVar(&closedEpochEvidence, "closed-epoch-evidence", "", "authenticated closed-epoch S1 evidence")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if !execute {
		return errors.New("agentfleet-server: --execute is required")
	}
	if (command == "candidate" || command == "diagnostic") && baselineManifest == "" {
		return errors.New("agentfleet: candidate baseline manifest is required")
	}
	if command == "diagnostic" && profileName != "200" && profileName != string(DatasetProfileDiagnostic200) && profileName != DiagnosticEvents2x {
		return fmt.Errorf("agentfleet: unsupported diagnostic profile %q", profileName)
	}
	if command == "diagnostic" && profileName == DiagnosticEvents2x && closedEpochEvidence == "" {
		return errors.New("agentfleet: events-2x requires closed-epoch S1 evidence")
	}
	if command == "disruption" && caseName != EventRecoveryCase && caseName != DirectedStreamCase {
		return fmt.Errorf("agentfleet: unsupported disruption case %q", caseName)
	}
	if command == "disruption" && caseName == DirectedStreamCase && (serverPodA == "" || serverPodB == "" || serverPodA == serverPodB) {
		return errors.New("agentfleet: directed stream requires two distinct selected server pods")
	}
	if caseName != DirectedStreamCase && (serverPodA != "" || serverPodB != "") {
		return errors.New("agentfleet: server pod flags are allowed only for directed-stream")
	}
	opts, err := liveOptionsFromEnv(runID, orgID)
	if err != nil {
		return err
	}
	if shapePath != "" {
		opts.ShapePath = shapePath
	}
	if command == "baseline" {
		orchestrator := &Orchestrator{opts: opts}
		return orchestrator.RunBaseline(ctx)
	}
	if command == "candidate" {
		orchestrator := &Orchestrator{opts: opts}
		return orchestrator.RunCandidate(ctx, baselineManifest)
	}
	if command == "diagnostic" {
		orchestrator := &Orchestrator{opts: opts}
		if profileName == DiagnosticEvents2x {
			return orchestrator.RunDiagnosticEvents2x(ctx, baselineManifest, closedEpochEvidence)
		}
		return orchestrator.RunDiagnostic200(ctx, baselineManifest)
	}
	if command == "disruption" {
		opts.ServerPodA, opts.ServerPodB = serverPodA, serverPodB
		orchestrator := &Orchestrator{opts: opts}
		return orchestrator.RunDisruption(ctx, caseName)
	}
	if command == "authz-matrix" {
		return runPermissionMatrixCLI(ctx, opts)
	}
	shape, err := LoadCapturedShape(opts.ShapePath)
	if err != nil {
		return err
	}
	fixture, err := GenerateFleet(shape, opts.RunID, opts.OrgID)
	if err != nil {
		return err
	}
	database, err := db.Connect(ctx, opts.DSN)
	if err != nil {
		return err
	}
	orchestrator := &Orchestrator{opts: opts, fixture: fixture, database: database}
	evidence := orchestrator.cleanup(ctx)
	if !evidence.Complete() {
		return errors.New("agentfleet-server: cleanup/restoration incomplete")
	}
	return nil
}

func liveOptionsFromEnv(runID, orgID string) (LiveOptions, error) {
	cfg := PreflightConfig{}
	// Ownership and baseline identity are explicit environment inputs so the
	// same options are shared by baseline and cleanup without shell secrets.
	cfg.ExpectedContext = os.Getenv("AGENTFLEET_EXPECTED_CONTEXT")
	cfg.ExpectedNamespace = ExpectedNamespace
	cfg.ExpectedIngress = ExpectedIngress
	cfg.BaselineSHA = os.Getenv("AGENTFLEET_BASELINE_SHA")
	cfg.BaselineImageDigest = os.Getenv("AGENTFLEET_BASELINE_IMAGE_DIGEST")
	cfg.TargetSHA = os.Getenv("AGENTFLEET_TARGET_SHA")
	cfg.TargetImageDigest = os.Getenv("AGENTFLEET_TARGET_IMAGE_DIGEST")
	cfg.CapacityApproved = os.Getenv("AGENTFLEET_CAPACITY_APPROVED") == "true"
	cfg.DiagnosticCapacityApproved = os.Getenv("AGENTFLEET_DIAGNOSTIC_CAPACITY_APPROVED") == "true"
	cfg.PgStatStatements = os.Getenv("AGENTFLEET_PG_STAT_STATEMENTS") == "true"
	cfg.NativeOpenFGAMetrics = os.Getenv("AGENTFLEET_NATIVE_OPENFGA_METRICS") == "true"
	cfg.PrometheusCNPG = os.Getenv("AGENTFLEET_PROMETHEUS_CNPG") == "true"
	cfg.ResetOwnerApproved = os.Getenv("AGENTFLEET_RESET_OWNER_APPROVED") == "true"
	cfg.BackupVerified = os.Getenv("AGENTFLEET_BACKUP_VERIFIED") == "true"
	cfg.JanitorOwnerApproved = os.Getenv("AGENTFLEET_JANITOR_OWNER_APPROVED") == "true"
	cfg.NoCompetingLoad = os.Getenv("AGENTFLEET_NO_COMPETING_LOAD") == "true"
	cfg.TokenTTLProven = os.Getenv("AGENTFLEET_TOKEN_TTL_PROVEN") == "true"
	cfg.BruteForceOff = os.Getenv("AGENTFLEET_BRUTE_FORCE_OFF") == "true"
	keycloak := KeycloakConfig{
		BaseURL: os.Getenv("AGENTFLEET_KEYCLOAK_BASE_URL"), Realm: envDefault("AGENTFLEET_KEYCLOAK_REALM", "inari"),
		AdminClientID: os.Getenv("AGENTFLEET_KEYCLOAK_ADMIN_CLIENT_ID"), AdminSecret: os.Getenv("AGENTFLEET_KEYCLOAK_ADMIN_SECRET"),
		ControlPlane: envDefault("AGENTFLEET_AGENT_STREAM_ADDRESS", ExpectedAgentStream),
	}
	simulatorImage := os.Getenv("AGENTFLEET_SIMULATOR_IMAGE")
	repository, tag := splitImage(simulatorImage)
	var prometheus *PrometheusClient
	if endpoint := os.Getenv("AGENTFLEET_PROMETHEUS_URL"); endpoint != "" {
		prometheus = &PrometheusClient{Endpoint: endpoint}
	}
	opts := LiveOptions{
		Preflight: cfg, RunID: runID, OrgID: orgID,
		ArtifactRoot: envDefault("AGENTFLEET_ARTIFACT_ROOT", "/tmp/agentfleet-evidence"),
		ShapePath:    os.Getenv("AGENTFLEET_SHAPE_PATH"), DSN: os.Getenv("AGENTFLEET_DATABASE_URL"),
		Keycloak:   keycloak,
		OpenFGA:    TupleWriter{Endpoint: os.Getenv("AGENTFLEET_OPENFGA_URL"), StoreID: os.Getenv("AGENTFLEET_OPENFGA_STORE_ID"), StoreName: envDefault("AGENTFLEET_OPENFGA_STORE_NAME", "inari"), ModelID: os.Getenv("AGENTFLEET_OPENFGA_MODEL_ID")},
		Prometheus: prometheus, SimulatorImage: simulatorImage,
		HarnessSHAs: map[string]string{"inari-agent": os.Getenv("AGENTFLEET_AGENT_SHA"), "inari-server": os.Getenv("AGENTFLEET_SERVER_SHA")},
		Runner:      ExecRunner{},
		EventRecoveryExecutor: &ProcessEventRecoveryExecutor{
			TestBinary: os.Getenv("AGENTFLEET_RECOVERY_TEST_BINARY"), ServerBinary: os.Getenv("AGENTFLEET_SERVER_BINARY"),
			Metrics: newRecoveryMetricSourceFromEnv(),
		},
		EventRecoveryCleanupCommand: os.Getenv("AGENTFLEET_RECOVERY_CLEANUP_COMMAND"),
		DirectedExecutor: &ProcessDirectedStreamExecutor{
			AgentBinary: os.Getenv("AGENTFLEET_AGENT_BINARY"), AgentBinarySHA256: os.Getenv("AGENTFLEET_AGENT_BINARY_SHA256"),
		},
		BackupCommand: os.Getenv("AGENTFLEET_BACKUP_COMMAND"), SuspendResetCommand: os.Getenv("AGENTFLEET_SUSPEND_RESET_COMMAND"),
		ResumeResetCommand: os.Getenv("AGENTFLEET_RESUME_RESET_COMMAND"), JanitorCommand: os.Getenv("AGENTFLEET_JANITOR_COMMAND"),
		ExternalArtifactBase: os.Getenv("AGENTFLEET_EXTERNAL_ARTIFACT_BASE"), ResetStateCommand: os.Getenv("AGENTFLEET_RESET_STATE_COMMAND"),
		Canary: CanaryOptions{
			APIBase: "https://" + ExpectedIngress, KeycloakURL: envDefault("AGENTFLEET_KEYCLOAK_PUBLIC_URL", "https://auth-e2e.7kgroup.org"),
			AgentControlPlane: envDefault("AGENTFLEET_AGENT_CONTROL_PLANE", "https://"+ExpectedAgentIngress),
			TenantSlug:        "e2e-org", TenantID: orgID, RunID: runID,
			ChartPath: os.Getenv("AGENTFLEET_AGENT_CHART_PATH"), AgentRepository: os.Getenv("AGENTFLEET_AGENT_REPOSITORY"), AgentTag: os.Getenv("AGENTFLEET_AGENT_TAG"),
			ObserverRepository: repository, ObserverTag: tag, ESOSecretStore: os.Getenv("AGENTFLEET_ESO_SECRET_STORE"),
			PersonaPassword: os.Getenv("E2E_PASSWORD"), ControlTokenFile: os.Getenv("AGENTFLEET_CONTROL_TOKEN_FILE"),
		},
	}
	return opts, nil
}

func splitImage(image string) (string, string) {
	idx := strings.LastIndex(image, ":")
	if idx <= 0 || idx == len(image)-1 {
		return image, "latest"
	}
	return image[:idx], image[idx+1:]
}

func envDefault(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
