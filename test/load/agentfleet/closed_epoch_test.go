package agentfleet

import (
	"strings"
	"testing"
)

func TestSimulatorImageDigest(t *testing.T) {
	digest := strings.Repeat("a", 64)
	got, err := simulatorImageDigest("harbor.example/run/simulator:tag@sha256:" + digest)
	if err != nil || got != digest {
		t.Fatalf("valid simulator digest = %q, %v", got, err)
	}
	for _, reference := range []string{
		"harbor.example/run/simulator:tag",
		"harbor.example/run/simulator:tag@sha256:abcd",
		"harbor.example/run/simulator:tag@sha256:" + strings.Repeat("A", 64),
	} {
		if _, err := simulatorImageDigest(reference); err == nil {
			t.Fatalf("invalid simulator reference %q passed", reference)
		}
	}
}

func TestClosedEpochTargetIdentity(t *testing.T) {
	baselineSHA := strings.Repeat("a", 40)
	targetSHA := strings.Repeat("b", 40)
	baselineDigest := "sha256:" + strings.Repeat("c", 64)
	targetDigest := "sha256:" + strings.Repeat("d", 64)
	o := &Orchestrator{opts: LiveOptions{Preflight: PreflightConfig{
		BaselineSHA: baselineSHA, BaselineImageDigest: baselineDigest,
		TargetSHA: targetSHA, TargetImageDigest: targetDigest,
	}}}
	o.mode = "pre-cleanup-baseline"
	sha, digest, err := o.closedEpochTargetIdentity()
	if err != nil || sha != baselineSHA || digest != strings.TrimPrefix(baselineDigest, "sha256:") {
		t.Fatalf("baseline identity = %q, %q, %v", sha, digest, err)
	}
	o.mode = "candidate"
	sha, digest, err = o.closedEpochTargetIdentity()
	if err != nil || sha != targetSHA || digest != strings.TrimPrefix(targetDigest, "sha256:") {
		t.Fatalf("candidate identity = %q, %q, %v", sha, digest, err)
	}
	o.opts.Preflight.TargetImageDigest = ""
	if _, _, err := o.closedEpochTargetIdentity(); err == nil {
		t.Fatal("missing candidate image digest passed")
	}
}
