package agentfleet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type ContainerRestartState struct {
	RestartCount int       `json:"restartCount"`
	Reason       string    `json:"reason,omitempty"`
	FinishedAt   time.Time `json:"finishedAt,omitempty"`
}

type PodRestartState struct {
	Name       string                           `json:"name"`
	Containers map[string]ContainerRestartState `json:"containers"`
}

type PodRestartSnapshot struct {
	ObservedAt time.Time                  `json:"observedAt"`
	Pods       map[string]PodRestartState `json:"pods"`
}

type RestartDeltaEntry struct {
	Pod       string `json:"pod"`
	Container string `json:"container"`
	Restarts  int    `json:"restarts"`
	OOMKilled bool   `json:"oomKilled,omitempty"`
	Panic     bool   `json:"panic,omitempty"`
}

type PodRestartDelta struct {
	Observed            bool                `json:"observed"`
	BeforePods          int                 `json:"beforePods"`
	AfterPods           int                 `json:"afterPods"`
	Unexpected          int                 `json:"unexpected"`
	OOMKilled           int                 `json:"oomKilled"`
	Panics              int                 `json:"panics"`
	RestartedContainers []RestartDeltaEntry `json:"restartedContainers,omitempty"`
}

func observePodRestarts(ctx context.Context, runner CommandRunner, runID string) (PodRestartSnapshot, error) {
	raw, err := runner.Run(ctx, "kubectl", "--namespace", ExpectedNamespace, "get", "pods", "-o", "json")
	if err != nil {
		return PodRestartSnapshot{}, err
	}
	var payload struct {
		Items []struct {
			Metadata struct {
				Name   string            `json:"name"`
				UID    string            `json:"uid"`
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
			Status struct {
				Containers []struct {
					Name         string `json:"name"`
					RestartCount int    `json:"restartCount"`
					LastState    struct {
						Terminated *struct {
							Reason     string    `json:"reason"`
							FinishedAt time.Time `json:"finishedAt"`
						} `json:"terminated"`
					} `json:"lastState"`
				} `json:"containerStatuses"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return PodRestartSnapshot{}, err
	}
	snapshot := PodRestartSnapshot{ObservedAt: time.Now().UTC(), Pods: map[string]PodRestartState{}}
	serverPods, simulatorPods := 0, 0
	for _, pod := range payload.Items {
		isSimulator := pod.Metadata.Labels["agentfleet/run-id"] == runID
		isServer := pod.Metadata.Labels["app.kubernetes.io/name"] == "inari-server"
		if !isSimulator && !isServer {
			continue
		}
		if pod.Metadata.UID == "" || pod.Metadata.Name == "" {
			return PodRestartSnapshot{}, errors.New("agentfleet: observed pod lacks name/UID")
		}
		if isServer {
			serverPods++
		} else {
			simulatorPods++
		}
		state := PodRestartState{Name: pod.Metadata.Name, Containers: map[string]ContainerRestartState{}}
		for _, container := range pod.Status.Containers {
			restart := ContainerRestartState{RestartCount: container.RestartCount}
			if container.LastState.Terminated != nil {
				restart.Reason = container.LastState.Terminated.Reason
				restart.FinishedAt = container.LastState.Terminated.FinishedAt
			}
			state.Containers[container.Name] = restart
		}
		snapshot.Pods[pod.Metadata.UID] = state
	}
	if serverPods == 0 || simulatorPods != 4 {
		return PodRestartSnapshot{}, fmt.Errorf("agentfleet: restart observation needs one or more server pods and four simulator pods, got %d/%d", serverPods, simulatorPods)
	}
	return snapshot, nil
}

func diffPodRestarts(ctx context.Context, runner CommandRunner, before, after PodRestartSnapshot) (PodRestartDelta, error) {
	if len(before.Pods) == 0 || len(after.Pods) == 0 || !after.ObservedAt.After(before.ObservedAt) {
		return PodRestartDelta{}, errors.New("agentfleet: invalid restart observation snapshots")
	}
	delta := PodRestartDelta{BeforePods: len(before.Pods), AfterPods: len(after.Pods)}
	for uid, current := range after.Pods {
		previousPod := before.Pods[uid]
		for name, container := range current.Containers {
			baseline := previousPod.Containers[name].RestartCount
			restarts := container.RestartCount - baseline
			if restarts < 0 {
				return PodRestartDelta{}, fmt.Errorf("agentfleet: restart count decreased for %s/%s", current.Name, name)
			}
			if restarts == 0 {
				continue
			}
			entry := RestartDeltaEntry{Pod: current.Name, Container: name, Restarts: restarts, OOMKilled: container.Reason == "OOMKilled"}
			logs, err := runner.Run(ctx, "kubectl", "--namespace", ExpectedNamespace, "logs", current.Name, "--container", name, "--previous")
			if err != nil {
				return PodRestartDelta{}, fmt.Errorf("agentfleet: read previous logs for %s/%s: %w", current.Name, name, err)
			}
			entry.Panic = strings.Contains(logs, "panic:") || strings.Contains(logs, "fatal error:")
			delta.RestartedContainers = append(delta.RestartedContainers, entry)
			delta.Unexpected += restarts
			if entry.OOMKilled {
				delta.OOMKilled++
			}
			if entry.Panic {
				delta.Panics++
			}
		}
	}
	delta.Observed = true
	return delta, nil
}
