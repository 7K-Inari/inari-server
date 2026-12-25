package agentfleet

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type staticRecoveryMetricSource struct{}

func (staticRecoveryMetricSource) StartEventRecoveryMetric(context.Context) error { return nil }
func (staticRecoveryMetricSource) ClaimExpiredDelta(context.Context) (int, error) { return 1, nil }

func TestProcessRecoveryExecutorRejectsMissingPrerequisites(t *testing.T) {
	var nilExecutor *ProcessEventRecoveryExecutor
	if _, err := nilExecutor.ExecuteEventRecovery(context.Background(), LiveOptions{}); err == nil {
		t.Fatal("nil executor passed")
	}
	executor := &ProcessEventRecoveryExecutor{Metrics: staticRecoveryMetricSource{}}
	if _, err := executor.ExecuteEventRecovery(context.Background(), LiveOptions{}); err == nil || !strings.Contains(err.Error(), "test binary") {
		t.Fatalf("missing test binary error = %v", err)
	}
	binary := filepath.Join(t.TempDir(), "helper")
	if err := os.WriteFile(binary, []byte("test"), 0o700); err != nil {
		t.Fatal(err)
	}
	executor.TestBinary = binary
	if _, err := executor.ExecuteEventRecovery(context.Background(), LiveOptions{}); err == nil || !strings.Contains(err.Error(), "server binary") {
		t.Fatalf("missing server binary error = %v", err)
	}
	executor.ServerBinary = binary
	if _, err := executor.ExecuteEventRecovery(context.Background(), LiveOptions{}); err == nil || !strings.Contains(err.Error(), "cleanup command") {
		t.Fatalf("missing cleanup command error = %v", err)
	}
}

func TestValidateRecoveryBinary(t *testing.T) {
	if err := validateRecoveryBinary("relative/path"); err == nil {
		t.Fatal("relative helper path passed")
	}
	path := filepath.Join(t.TempDir(), "helper")
	if err := os.WriteFile(path, []byte("test"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateRecoveryBinary(path); err == nil {
		t.Fatal("non-executable helper passed")
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := validateRecoveryBinary(path); err != nil {
		t.Fatalf("executable helper rejected: %v", err)
	}
}

func TestEventRecoverySlotNameIsBoundedAndRunScoped(t *testing.T) {
	first := eventRecoverySlotName("e2e-recovery-load")
	second := eventRecoverySlotName("e2e-other-load")
	if first == second || !eventRecoverySlotRE.MatchString(first) || !eventRecoverySlotRE.MatchString(second) {
		t.Fatalf("slot names = %q/%q", first, second)
	}
	if got := eventRecoverySlotName("e2e-" + strings.Repeat("x", 120) + "-load"); len(got) > 63 {
		t.Fatalf("long slot name = %d characters", len(got))
	}
}

func TestRecoveryEnvironmentOverridesWithoutDuplicateKeys(t *testing.T) {
	t.Setenv("INARI_DATABASE_URL", "postgres://old")
	opts := LiveOptions{DSN: "postgres://new", OpenFGA: TupleWriter{Endpoint: "http://fga.local"}}
	env := recoveryEnvironment(opts, map[string]string{"INARI_HTTP_ADDR": "127.0.0.1:19090"})
	seen := map[string]string{}
	for _, entry := range env {
		key, value, _ := strings.Cut(entry, "=")
		if seen[key] != "" {
			t.Fatalf("duplicate environment key %q", key)
		}
		seen[key] = value
	}
	if seen["INARI_DATABASE_URL"] != "postgres://new" || seen["INARI_OPENFGA_API_URL"] != "http://fga.local" || seen["INARI_HTTP_ADDR"] != "127.0.0.1:19090" {
		t.Fatalf("recovery environment overrides = %+v", seen)
	}
}
