package agentfleet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
)

// secretForNamespace copies only the Secret type/data and intended identity.
// Cluster-scoped metadata and Argo tracking annotations are never carried into
// a canary namespace. Secret bytes are returned, never logged.
func secretForNamespace(raw []byte, namespace string) ([]byte, error) {
	if namespace == "" {
		return nil, errors.New("agentfleet: canary pull-secret namespace is empty")
	}
	var secret map[string]any
	if err := json.Unmarshal(raw, &secret); err != nil {
		return nil, err
	}
	metadata, _ := secret["metadata"].(map[string]any)
	metadata["namespace"] = namespace
	for _, key := range []string{"resourceVersion", "uid", "creationTimestamp", "generation", "deletionTimestamp", "deletionGracePeriodSeconds", "ownerReferences", "managedFields", "finalizers", "annotations"} {
		delete(metadata, key)
	}
	secret["metadata"] = metadata
	return json.Marshal(secret)
}

func ensureCanaryPullSecrets(ctx context.Context, namespace string) error {
	raw, err := exec.CommandContext(ctx, "kubectl", "--namespace", ExpectedNamespace, "get", "secret", "harbor-docker-pull", "-o", "json").Output()
	if err != nil {
		return fmt.Errorf("agentfleet: read Harbor pull secret: %w", err)
	}
	raw, err = secretForNamespace(raw, namespace)
	if err != nil {
		return err
	}
	apply := exec.CommandContext(ctx, "kubectl", "--namespace", namespace, "apply", "-f", "-")
	apply.Stdin = bytes.NewReader(raw)
	if output, err := apply.CombinedOutput(); err != nil {
		return fmt.Errorf("agentfleet: apply canary Harbor pull secret: %w (%s)", err, bytes.TrimSpace(output))
	}
	patch := exec.CommandContext(ctx, "kubectl", "--namespace", namespace, "patch", "serviceaccount", "inari-agent", "--type=merge", "-p", `{"imagePullSecrets":[{"name":"harbor-docker-pull"}]}`)
	if output, err := patch.CombinedOutput(); err != nil {
		return fmt.Errorf("agentfleet: link canary Harbor pull secret: %w (%s)", err, bytes.TrimSpace(output))
	}
	return nil
}
