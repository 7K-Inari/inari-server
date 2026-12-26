package agentfleet

import (
	"strings"
	"testing"
)

func TestCanaryOIDCAccessManifestIsLeastPrivilegeAndRunScoped(t *testing.T) {
	manifest := canaryOIDCAccessManifest("e2e-v1-reference-test-load", "run-canary")
	for _, required := range []string{
		"resourceNames: [\"inari-agent-oidc-client\"]",
		"verbs: [\"get\"]",
		"name: inari-agent\n    namespace: run-canary",
		"agentfleet/run-id: e2e-v1-reference-test-load",
		"namespace: inari-e2e-agent",
	} {
		if !strings.Contains(manifest, required) {
			t.Fatalf("missing %q in %s", required, manifest)
		}
	}
	if strings.Contains(manifest, "client-secret") || strings.Contains(manifest, "resourceVersion") {
		t.Fatalf("manifest contains secret/cluster data: %s", manifest)
	}
	if got := canaryOIDCAccessName("e2e-v1-reference-test-load"); len(got) > 63 {
		t.Fatalf("RBAC name exceeds Kubernetes limit: %s", got)
	}
	if canaryOIDCAccessName("e2e-v1-reference-test-load") == canaryOIDCAccessName("e2e-v1-candidate-test-load") {
		t.Fatal("run IDs produce identical RBAC names")
	}
}
