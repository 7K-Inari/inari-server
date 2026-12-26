package agentfleet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os/exec"
)

const expectedAgentSecretNamespace = "inari-e2e-agent"

func canaryOIDCAccessName(runID string) string {
	digest := sha256.Sum256([]byte(runID))
	return "agentfleet-oidc-read-" + hex.EncodeToString(digest[:6])
}

func canaryOIDCAccessManifest(runID, canaryNamespace string) string {
	name := canaryOIDCAccessName(runID)
	return fmt.Sprintf(`apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: %s
  namespace: %s
  labels:
    agentfleet/run-id: %s
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["inari-agent-oidc-client"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: %s
  namespace: %s
  labels:
    agentfleet/run-id: %s
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: %s
subjects:
  - kind: ServiceAccount
    name: inari-agent
    namespace: %s
`, name, expectedAgentSecretNamespace, runID, name, expectedAgentSecretNamespace, runID, name, canaryNamespace)
}

func ensureCanaryOIDCSecretAccess(ctx context.Context, runID, canaryNamespace string) error {
	apply := exec.CommandContext(ctx, "kubectl", "apply", "-f", "-")
	apply.Stdin = bytes.NewBufferString(canaryOIDCAccessManifest(runID, canaryNamespace))
	if output, err := apply.CombinedOutput(); err != nil {
		return fmt.Errorf("agentfleet: grant canary OIDC secret access: %w (%s)", err, bytes.TrimSpace(output))
	}
	return nil
}

func deleteCanaryOIDCSecretAccess(ctx context.Context, runID string) error {
	delete := exec.CommandContext(ctx, "kubectl", "--namespace", expectedAgentSecretNamespace, "delete", "rolebinding,role", "-l", "agentfleet/run-id="+runID, "--ignore-not-found")
	if output, err := delete.CombinedOutput(); err != nil {
		return fmt.Errorf("agentfleet: delete canary OIDC secret access: %w (%s)", err, bytes.TrimSpace(output))
	}
	return nil
}
