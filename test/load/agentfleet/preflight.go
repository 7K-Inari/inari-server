package agentfleet

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// PreflightConfig records independently proven prerequisites. False means
// unproven and always blocks; it never means an optional gate.
type PreflightConfig struct {
	ExpectedContext            string
	ExpectedNamespace          string
	ExpectedIngress            string
	Mode                       string
	BaselineSHA                string
	BaselineImageDigest        string
	TargetSHA                  string
	TargetImageDigest          string
	RequiredAgents             int
	DiagnosticCapacityApproved bool
	CapacityApproved           bool
	PgStatStatements           bool
	NativeOpenFGAMetrics       bool
	PrometheusCNPG             bool
	ResetOwnerApproved         bool
	BackupVerified             bool
	JanitorOwnerApproved       bool
	NoCompetingLoad            bool
	TokenTTLProven             bool
	BruteForceOff              bool
}

type CommandRunner interface {
	Run(context.Context, string, ...string) (string, error)
}

type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s failed: %w", name, err)
	}
	return strings.TrimSpace(string(output)), nil
}

func exactHex(value string, bytes int) bool {
	if len(value) != bytes*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func ValidatePreflight(cfg PreflightConfig) error {
	var missing []string
	if cfg.ExpectedContext == "" {
		missing = append(missing, "expected context")
	}
	if cfg.ExpectedNamespace != ExpectedNamespace || cfg.ExpectedIngress != ExpectedIngress {
		missing = append(missing, "disposable target")
	}
	var identitySHA, identityDigest, identityName string
	switch cfg.Mode {
	case "", "pre-cleanup-baseline":
		identitySHA, identityDigest, identityName = cfg.BaselineSHA, cfg.BaselineImageDigest, "baseline SHA/digest"
	case "candidate", "diagnostic-200", DirectedStreamCase, DiagnosticEvents2x:
		identitySHA, identityDigest, identityName = cfg.TargetSHA, cfg.TargetImageDigest, "target SHA/digest"
	default:
		missing = append(missing, "valid run mode")
	}
	if identityName != "" && (!exactHex(identitySHA, 20) || !strings.HasPrefix(identityDigest, "sha256:") || !exactHex(strings.TrimPrefix(identityDigest, "sha256:"), 32)) {
		missing = append(missing, identityName)
	}
	requiredAgents := cfg.RequiredAgents
	if requiredAgents == 0 {
		requiredAgents = 100
	}
	capacityApproved := cfg.CapacityApproved
	capacityName := "100-agent capacity"
	if requiredAgents > 100 {
		capacityApproved = capacityApproved && cfg.DiagnosticCapacityApproved
		capacityName = fmt.Sprintf("%d-agent capacity", requiredAgents)
	}
	if cfg.Mode == DiagnosticEvents2x {
		capacityApproved = capacityApproved && cfg.DiagnosticCapacityApproved
		capacityName = "diagnostic capacity"
	}
	checks := []struct {
		ok   bool
		name string
	}{
		{capacityApproved, capacityName},
		{cfg.PgStatStatements, "pg_stat_statements"},
		{cfg.NativeOpenFGAMetrics, "native OpenFGA Check/ListObjects metrics"},
		{cfg.PrometheusCNPG, "Prometheus/CNPG metrics"},
		{cfg.ResetOwnerApproved, "nightly-reset owner approval"},
		{cfg.BackupVerified, "readable backup"},
		{cfg.JanitorOwnerApproved, "janitor/decommission ownership"},
		{cfg.NoCompetingLoad, "no competing load"},
		{cfg.TokenTTLProven, "planned-rotation token TTL"},
		{cfg.BruteForceOff, "Keycloak brute-force-off posture"},
	}
	for _, check := range checks {
		if !check.ok {
			missing = append(missing, check.name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("agentfleet: preflight blocked: %s", strings.Join(missing, ", "))
	}
	return nil
}

// RunPreflight performs read-only target identity checks only after every
// static prerequisite is proven. It cannot suspend reset or mutate the cluster.
func RunPreflight(ctx context.Context, cfg PreflightConfig, runner CommandRunner) error {
	if err := ValidatePreflight(cfg); err != nil {
		return err
	}
	if runner == nil {
		return errors.New("agentfleet: nil command runner")
	}
	contextName, err := runner.Run(ctx, "kubectl", "config", "current-context")
	if err != nil {
		return err
	}
	if strings.TrimSpace(contextName) != cfg.ExpectedContext {
		return fmt.Errorf("agentfleet: unexpected Kubernetes context %q", contextName)
	}
	if _, err := runner.Run(ctx, "kubectl", "--namespace", ExpectedNamespace, "get", "namespace", ExpectedNamespace, "-o", "name"); err != nil {
		return err
	}
	hosts, err := runner.Run(ctx, "kubectl", "--namespace", ExpectedNamespace, "get", "httproute", "-o", "jsonpath={.items[*].spec.hostnames}")
	if err != nil {
		return err
	}
	if !strings.Contains(hosts, ExpectedIngress) {
		return fmt.Errorf("agentfleet: expected ingress was not present in HTTPRoutes")
	}
	if !strings.Contains(hosts, ExpectedAgentIngress) {
		return fmt.Errorf("agentfleet: expected agent gateway ingress was not present in HTTPRoutes")
	}
	return nil
}

const (
	ExpectedNamespace    = "inari-e2e"
	ExpectedIngress      = "inari-e2e.7kgroup.org"
	ExpectedAgentIngress = "inari-e2e-gw.7kgroup.org"
	ExpectedAgentStream  = "http://inari-server.inari-e2e.svc.cluster.local:8080"
)
