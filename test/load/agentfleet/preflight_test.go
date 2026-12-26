package agentfleet

import (
	"context"
	"strings"
	"testing"
)

func validPreflight() PreflightConfig {
	return PreflightConfig{
		ExpectedContext: "disposable-e2e", ExpectedNamespace: "inari-e2e", ExpectedIngress: "inari-e2e.7kgroup.org",
		BaselineSHA: strings.Repeat("0", 40), BaselineImageDigest: "sha256:" + strings.Repeat("1", 64),
		CapacityApproved: true, PgStatStatements: true, NativeOpenFGAMetrics: true, PrometheusCNPG: true,
		ResetOwnerApproved: true, BackupVerified: true, JanitorOwnerApproved: true, NoCompetingLoad: true,
		TokenTTLProven: true, BruteForceOff: true,
	}
}

func TestValidatePreflightFailsOnEveryUnprovenPrerequisite(t *testing.T) {
	if err := ValidatePreflight(validPreflight()); err != nil {
		t.Fatalf("valid preflight rejected: %v", err)
	}
	cases := []func(*PreflightConfig){
		func(c *PreflightConfig) { c.ExpectedIngress = "production.example.com" },
		func(c *PreflightConfig) { c.PgStatStatements = false },
		func(c *PreflightConfig) { c.NativeOpenFGAMetrics = false },
		func(c *PreflightConfig) { c.ResetOwnerApproved = false },
		func(c *PreflightConfig) { c.JanitorOwnerApproved = false },
		func(c *PreflightConfig) { c.CapacityApproved = false },
		func(c *PreflightConfig) { c.BackupVerified = false },
	}
	for _, mutate := range cases {
		cfg := validPreflight()
		mutate(&cfg)
		if err := ValidatePreflight(cfg); err == nil {
			t.Fatalf("unproven prerequisite passed: %+v", cfg)
		}
	}
}

type fakeRunner struct {
	commands  []string
	omitAgent bool
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	f.commands = append(f.commands, name+" "+strings.Join(args, " "))
	if len(args) > 0 && args[0] == "config" && args[1] == "current-context" {
		return "disposable-e2e\n", nil
	}
	if strings.Contains(strings.Join(args, " "), "hostnames") {
		if f.omitAgent {
			return "inari-e2e.7kgroup.org\n", nil
		}
		return "inari-e2e.7kgroup.org inari-e2e-gw.7kgroup.org\n", nil
	}
	return "inari-e2e\n", nil
}

func TestValidatePreflightRejectsMalformedBaselineIdentity(t *testing.T) {
	cfg := validPreflight()
	cfg.BaselineSHA = "not-a-full-sha"
	if err := ValidatePreflight(cfg); err == nil {
		t.Fatal("malformed baseline SHA passed")
	}
	cfg = validPreflight()
	cfg.BaselineImageDigest = "sha256:not-a-full-digest"
	if err := ValidatePreflight(cfg); err == nil {
		t.Fatal("malformed baseline image digest passed")
	}
}

func TestRunPreflightUsesOnlyReadOnlyTargetChecks(t *testing.T) {
	runner := &fakeRunner{}
	if err := RunPreflight(context.Background(), validPreflight(), runner); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(runner.commands, "\n")
	if strings.Contains(joined, " apply") || strings.Contains(joined, " delete") || strings.Contains(joined, "restart") {
		t.Fatalf("preflight mutated target: %s", joined)
	}
	if !strings.Contains(joined, "current-context") {
		t.Fatalf("target identity was not proven: %s", joined)
	}
}

func TestRunPreflightRequiresAgentGatewayIngress(t *testing.T) {
	if err := RunPreflight(context.Background(), validPreflight(), &fakeRunner{omitAgent: true}); err == nil || !strings.Contains(err.Error(), "agent gateway ingress") {
		t.Fatalf("missing agent gateway ingress passed: %v", err)
	}
}
