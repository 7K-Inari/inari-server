package agentfleet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

type DirectedPodBinding struct {
	EndpointID      string
	PodName         string
	PodUID          string
	OwnerInstance   string
	ContainerID     string
	HTTPPort        int
	MetricsPort     int
	ImageDigest     string
	TargetRefSHA256 string
}

type kubernetesObjectReference struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

type kubernetesPod struct {
	Metadata struct {
		Name            string                      `json:"name"`
		UID             string                      `json:"uid"`
		OwnerReferences []kubernetesObjectReference `json:"ownerReferences"`
	} `json:"metadata"`
	Spec struct {
		Containers []struct {
			Name string `json:"name"`
			Env  []struct {
				Name      string `json:"name"`
				Value     string `json:"value"`
				ValueFrom struct {
					FieldRef struct {
						FieldPath string `json:"fieldPath"`
					} `json:"fieldRef"`
				} `json:"valueFrom"`
			} `json:"env"`
			Ports []struct {
				Name          string `json:"name"`
				ContainerPort int    `json:"containerPort"`
			} `json:"ports"`
		} `json:"containers"`
	} `json:"spec"`
	ContainerStatuses []struct {
		Name        string `json:"name"`
		Ready       bool   `json:"ready"`
		ContainerID string `json:"containerID"`
		ImageID     string `json:"imageID"`
	} `json:"containerStatuses"`
}

func DirectedTargetRefSHA256(runID, namespace, podName, podUID string) string {
	parts := []string{runID, namespace, podName, podUID}
	var raw strings.Builder
	for _, part := range parts {
		fmt.Fprintf(&raw, "%d:%s|", len(part), part)
	}
	digest := sha256.Sum256([]byte(raw.String()))
	return hex.EncodeToString(digest[:])
}

func resolveDirectedPod(ctx context.Context, runner CommandRunner, runID, endpointID, podName, targetDigest string) (DirectedPodBinding, error) {
	if endpointID != "server-a" && endpointID != "server-b" {
		return DirectedPodBinding{}, errors.New("agentfleet: directed endpoint ID is invalid")
	}
	if !validRunID(runID) || podName == "" || runner == nil || !strings.HasPrefix(targetDigest, "sha256:") || !exactLowerHex(strings.TrimPrefix(targetDigest, "sha256:"), 32) {
		return DirectedPodBinding{}, errors.New("agentfleet: selected pod, runner and exact target digest are required")
	}
	raw, err := runner.Run(ctx, "kubectl", "--namespace", ExpectedNamespace, "get", "pod", podName, "-o", "json")
	if err != nil {
		return DirectedPodBinding{}, err
	}
	var pod kubernetesPod
	if err := json.Unmarshal([]byte(raw), &pod); err != nil {
		return DirectedPodBinding{}, fmt.Errorf("agentfleet: decode selected pod: %w", err)
	}
	if pod.Metadata.Name != podName || pod.Metadata.UID == "" || len(pod.Metadata.OwnerReferences) != 1 || pod.Metadata.OwnerReferences[0].Kind != "ReplicaSet" {
		return DirectedPodBinding{}, errors.New("agentfleet: selected pod identity/owner is incomplete")
	}
	rsName := pod.Metadata.OwnerReferences[0].Name
	rawRS, err := runner.Run(ctx, "kubectl", "--namespace", ExpectedNamespace, "get", "replicaset", rsName, "-o", "json")
	if err != nil {
		return DirectedPodBinding{}, err
	}
	var rs struct {
		Metadata struct {
			OwnerReferences []kubernetesObjectReference `json:"ownerReferences"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal([]byte(rawRS), &rs); err != nil {
		return DirectedPodBinding{}, fmt.Errorf("agentfleet: decode selected ReplicaSet: %w", err)
	}
	if len(rs.Metadata.OwnerReferences) != 1 || rs.Metadata.OwnerReferences[0].Kind != "Deployment" || rs.Metadata.OwnerReferences[0].Name != "inari-server" {
		return DirectedPodBinding{}, errors.New("agentfleet: selected pod is not owned by deployment/inari-server")
	}
	var ownerInstance string
	httpPort := 0
	metricsPort := 0
	for _, container := range pod.Spec.Containers {
		if container.Name != "server" {
			continue
		}
		hasHTTP := false
		hasMetrics := false
		for _, port := range container.Ports {
			switch port.Name {
			case "http":
				hasHTTP = true
				httpPort = port.ContainerPort
			case "metrics":
				hasMetrics = true
				metricsPort = port.ContainerPort
			}
		}
		if !hasHTTP || httpPort <= 0 {
			return DirectedPodBinding{}, errors.New("agentfleet: selected server container has no named http port")
		}
		if !hasMetrics || metricsPort <= 0 {
			return DirectedPodBinding{}, errors.New("agentfleet: selected server container has no named private metrics port")
		}
		for _, env := range container.Env {
			if env.Name != "INARI_AGENT_INSTANCE_ID" {
				continue
			}
			switch {
			case env.Value != "":
				ownerInstance = env.Value
			case env.ValueFrom.FieldRef.FieldPath == "metadata.uid":
				ownerInstance = pod.Metadata.UID
			case env.ValueFrom.FieldRef.FieldPath == "metadata.name":
				ownerInstance = pod.Metadata.Name
			default:
				return DirectedPodBinding{}, errors.New("agentfleet: agent instance identity is not a verifiable per-pod value")
			}
		}
	}
	if ownerInstance == "" {
		return DirectedPodBinding{}, errors.New("agentfleet: selected pod has no unambiguous agent owner identity")
	}
	ready := false
	containerID := ""
	for _, status := range pod.ContainerStatuses {
		if status.Name == "server" {
			ready = status.Ready && status.ContainerID != "" && strings.HasSuffix(status.ImageID, "@"+targetDigest)
			containerID = status.ContainerID
		}
	}
	if !ready {
		return DirectedPodBinding{}, errors.New("agentfleet: selected server container is not ready and digest-matched")
	}
	return DirectedPodBinding{
		EndpointID: endpointID, PodName: podName, PodUID: pod.Metadata.UID,
		OwnerInstance: ownerInstance, ContainerID: containerID, HTTPPort: httpPort, MetricsPort: metricsPort, ImageDigest: targetDigest,
		TargetRefSHA256: DirectedTargetRefSHA256(runID, ExpectedNamespace, podName, pod.Metadata.UID),
	}, nil
}

func ValidateDirectedBindingPair(a, b DirectedPodBinding) error {
	if a.EndpointID != "server-a" || b.EndpointID != "server-b" || a.PodUID == b.PodUID || a.OwnerInstance == b.OwnerInstance || a.TargetRefSHA256 == b.TargetRefSHA256 {
		return errors.New("agentfleet: selected pods must have distinct UIDs, owner identities and target references")
	}
	return nil
}
