package agentfleet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"time"
)

func canaryRegistrationLocalityPatch(namespace string) ([]byte, error) {
	return json.Marshal(map[string]any{
		"data": map[string]string{"secret-namespace": namespace},
	})
}

func canaryObserverArgs(opts CanaryOptions, namespace string) []string {
	return []string{
		"--health-probe-bind-address=:8081",
		"--metrics-bind-address=:8080",
		"--control-plane=" + canaryAgentControlPlane(opts),
		"--tenant-id=" + opts.TenantID,
		"--namespace=" + namespace,
		"--helm-namespaces=" + namespace,
	}
}

func awaitCanaryDeliveryObjects(ctx context.Context, namespace string) error {
	deadline := time.NewTimer(3 * time.Minute)
	defer deadline.Stop()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		_, configMapErr := exec.CommandContext(ctx, "kubectl", "--namespace", namespace, "get", "configmap/inari-agent-registration", "-o", "name").Output()
		_, secretErr := exec.CommandContext(ctx, "kubectl", "--namespace", namespace, "get", "secret/inari-agent-oidc-client", "-o", "name").Output()
		if configMapErr == nil && secretErr == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("agentfleet: canary registration ConfigMap and OIDC Secret did not appear")
		case <-ticker.C:
		}
	}
}

// ensureCanaryRegistrationLocality changes only non-secret delivery metadata.
// The hub's static registration response names the platform agent namespace,
// while this canary's ExternalSecret intentionally lives in its run namespace.
func ensureCanaryRegistrationLocality(ctx context.Context, namespace string) error {
	if err := awaitCanaryDeliveryObjects(ctx, namespace); err != nil {
		return err
	}
	patch, err := canaryRegistrationLocalityPatch(namespace)
	if err != nil {
		return err
	}
	if output, err := exec.CommandContext(ctx, "kubectl", "--namespace", namespace, "patch", "configmap/inari-agent-registration", "--type=merge", "--patch", string(patch)).CombinedOutput(); err != nil {
		return fmt.Errorf("agentfleet: localize canary OIDC delivery: %w (%s)", err, bytes.TrimSpace(output))
	}
	if output, err := exec.CommandContext(ctx, "kubectl", "--namespace", namespace, "rollout", "restart", "deployment/inari-agent").CombinedOutput(); err != nil {
		return fmt.Errorf("agentfleet: restart localized canary agent: %w (%s)", err, bytes.TrimSpace(output))
	}
	return nil
}

func ensureCanaryObserverArguments(ctx context.Context, opts CanaryOptions, namespace string) error {
	patch, err := json.Marshal(map[string]any{
		"spec": map[string]any{
			"template": map[string]any{
				"spec": map[string]any{
					"containers": []map[string]any{{
						"name": "manager",
						"args": canaryObserverArgs(opts, namespace),
					}},
				},
			},
		},
	})
	if err != nil {
		return err
	}
	if output, err := exec.CommandContext(ctx, "kubectl", "--namespace", namespace, "patch", "deployment/inari-agent", "--type=strategic", "--patch", string(patch)).CombinedOutput(); err != nil {
		return fmt.Errorf("agentfleet: configure canary observer arguments: %w (%s)", err, bytes.TrimSpace(output))
	}
	return nil
}
