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

func canaryObserverPodName(raw []byte, expectedImage string) (string, error) {
	if expectedImage == "" {
		return "", errors.New("agentfleet: observer image is required")
	}
	var pods struct {
		Items []struct {
			Metadata struct {
				Name              string  `json:"name"`
				DeletionTimestamp *string `json:"deletionTimestamp"`
			} `json:"metadata"`
			Spec struct {
				Containers []struct {
					Name  string `json:"name"`
					Image string `json:"image"`
				} `json:"containers"`
			} `json:"spec"`
			Status struct {
				Phase             string `json:"phase"`
				ContainerStatuses []struct {
					Name  string `json:"name"`
					Ready bool   `json:"ready"`
				} `json:"containerStatuses"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &pods); err != nil {
		return "", err
	}
	var matches []string
	for _, pod := range pods.Items {
		if pod.Metadata.Name == "" || pod.Metadata.DeletionTimestamp != nil || pod.Status.Phase != "Running" {
			continue
		}
		imageMatches := false
		for _, container := range pod.Spec.Containers {
			if container.Name == "manager" && container.Image == expectedImage {
				imageMatches = true
			}
		}
		ready := false
		for _, container := range pod.Status.ContainerStatuses {
			if container.Name == "manager" && container.Ready {
				ready = true
			}
		}
		if imageMatches && ready {
			matches = append(matches, pod.Metadata.Name)
		}
	}
	if len(matches) != 1 {
		return "", fmt.Errorf("agentfleet: expected one ready observer pod, found %d", len(matches))
	}
	return matches[0], nil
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
