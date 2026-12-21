package agentfleet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"time"
)

type ResetState struct {
	DesiredState string    `json:"desiredState"`
	Schedule     string    `json:"schedule"`
	NextRun      time.Time `json:"nextRun"`
}

type RestorationState struct {
	CapturedAt  time.Time        `json:"capturedAt"`
	Deployments map[string]int32 `json:"deployments"`
	Nodes       map[string]bool  `json:"nodes"`
	Reset       ResetState       `json:"reset"`
}

type RestorationEvidence struct {
	OriginalCaptured bool      `json:"originalCaptured"`
	FinalObserved    bool      `json:"finalObserved"`
	DeploymentCount  int       `json:"deploymentCount"`
	NodeCount        int       `json:"nodeCount"`
	Schedule         string    `json:"schedule,omitempty"`
	ExpectedNextRun  time.Time `json:"expectedNextRun,omitempty"`
	ObservedNextRun  time.Time `json:"observedNextRun,omitempty"`
}

func validateResetState(state ResetState) error {
	if state.DesiredState != "enabled" || state.Schedule == "" || state.NextRun.IsZero() {
		return errors.New("agentfleet: reset state must be enabled with a schedule and next-run timestamp")
	}
	return nil
}

func observeRestorationState(ctx context.Context, runner CommandRunner, runID, resetCommand string) (RestorationState, error) {
	if resetCommand == "" {
		return RestorationState{}, errors.New("agentfleet: reset state command is required")
	}
	state := RestorationState{CapturedAt: time.Now().UTC(), Deployments: map[string]int32{}, Nodes: map[string]bool{}}
	deploymentRaw, err := runner.Run(ctx, "kubectl", "--namespace", ExpectedNamespace, "get", "deployments", "-o", "json")
	if err != nil {
		return RestorationState{}, err
	}
	var deployments struct {
		Items []struct {
			Metadata struct {
				Name   string            `json:"name"`
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
			Spec struct {
				Replicas *int32 `json:"replicas"`
			} `json:"spec"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(deploymentRaw), &deployments); err != nil {
		return RestorationState{}, err
	}
	for _, deployment := range deployments.Items {
		if deployment.Metadata.Labels["agentfleet/run-id"] == runID {
			continue
		}
		if deployment.Metadata.Name == "" || deployment.Spec.Replicas == nil {
			return RestorationState{}, errors.New("agentfleet: deployment observation lacks name/replicas")
		}
		state.Deployments[deployment.Metadata.Name] = *deployment.Spec.Replicas
	}
	if replicas, ok := state.Deployments["inari-server"]; !ok || replicas <= 0 {
		return RestorationState{}, errors.New("agentfleet: inari-server desired replicas were not observed")
	}
	nodeRaw, err := runner.Run(ctx, "kubectl", "get", "nodes", "-o", "json")
	if err != nil {
		return RestorationState{}, err
	}
	var nodes struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Spec struct {
				Unschedulable bool `json:"unschedulable"`
			} `json:"spec"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(nodeRaw), &nodes); err != nil {
		return RestorationState{}, err
	}
	for _, node := range nodes.Items {
		if node.Metadata.Name == "" {
			return RestorationState{}, errors.New("agentfleet: node observation lacks name")
		}
		state.Nodes[node.Metadata.Name] = node.Spec.Unschedulable
	}
	if len(state.Nodes) == 0 {
		return RestorationState{}, errors.New("agentfleet: no node scheduling state observed")
	}
	resetRaw, err := runner.Run(ctx, resetCommand)
	if err != nil {
		return RestorationState{}, err
	}
	if err := json.Unmarshal([]byte(resetRaw), &state.Reset); err != nil {
		return RestorationState{}, fmt.Errorf("agentfleet: invalid reset state: %w", err)
	}
	if err := validateResetState(state.Reset); err != nil {
		return RestorationState{}, err
	}
	return state, nil
}

func evaluateRestoration(original, observed RestorationState) (RestorationEvidence, error) {
	evidence := RestorationEvidence{
		OriginalCaptured: len(original.Deployments) > 0 && len(original.Nodes) > 0 && validateResetState(original.Reset) == nil,
		FinalObserved:    len(observed.Deployments) > 0 && len(observed.Nodes) > 0 && validateResetState(observed.Reset) == nil,
		DeploymentCount:  len(observed.Deployments), NodeCount: len(observed.Nodes),
		Schedule: observed.Reset.Schedule, ExpectedNextRun: original.Reset.NextRun, ObservedNextRun: observed.Reset.NextRun,
	}
	if !evidence.OriginalCaptured || !evidence.FinalObserved {
		return evidence, errors.New("agentfleet: incomplete original/final restoration observations")
	}
	if !reflect.DeepEqual(original.Deployments, observed.Deployments) {
		return evidence, errors.New("agentfleet: desired deployment replicas differ from the original state")
	}
	if !reflect.DeepEqual(original.Nodes, observed.Nodes) {
		return evidence, errors.New("agentfleet: node scheduling differs from the original state")
	}
	if original.Reset.DesiredState != observed.Reset.DesiredState || original.Reset.Schedule != observed.Reset.Schedule {
		return evidence, errors.New("agentfleet: reset desired state or schedule differs from the original state")
	}
	if !original.Reset.NextRun.Equal(observed.Reset.NextRun) {
		return evidence, errors.New("agentfleet: reset next-run configuration differs from the original state")
	}
	return evidence, nil
}

func loadRestorationState(path string) (RestorationState, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return RestorationState{}, err
	}
	var state RestorationState
	if err := json.Unmarshal(raw, &state); err != nil {
		return RestorationState{}, err
	}
	if len(state.Deployments) == 0 || len(state.Nodes) == 0 {
		return RestorationState{}, errors.New("agentfleet: saved restoration state is incomplete")
	}
	if err := validateResetState(state.Reset); err != nil {
		return RestorationState{}, err
	}
	return state, nil
}
