package agentfleet

import (
	"context"
	"errors"
	"testing"
	"time"
)

type restartLogRunner struct {
	logs      string
	logsByPod map[string]string
	err       error
}

func (r restartLogRunner) Run(_ context.Context, _ string, args ...string) (string, error) {
	if r.err != nil {
		return "", r.err
	}
	if len(args) > 3 && args[2] == "logs" {
		return r.logsByPod[args[3]], nil
	}
	return r.logs, nil
}

func restartSnapshots() (PodRestartSnapshot, PodRestartSnapshot) {
	start := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	before := PodRestartSnapshot{ObservedAt: start, Pods: map[string]PodRestartState{}}
	after := PodRestartSnapshot{ObservedAt: start.Add(time.Minute), Pods: map[string]PodRestartState{}}
	for _, name := range []string{"server", "shard-0", "shard-1", "shard-2", "shard-3"} {
		before.Pods[name+"-uid"] = PodRestartState{Name: name, Containers: map[string]ContainerRestartState{"main": {}}}
		after.Pods[name+"-uid"] = PodRestartState{Name: name, Containers: map[string]ContainerRestartState{"main": {}}}
	}
	return before, after
}

func TestDiffPodRestartsRequiresObservedInputs(t *testing.T) {
	if _, err := diffPodRestarts(context.Background(), restartLogRunner{}, PodRestartSnapshot{}, PodRestartSnapshot{}); err == nil {
		t.Fatal("missing restart observations passed")
	}
	before, after := restartSnapshots()
	delta, err := diffPodRestarts(context.Background(), restartLogRunner{}, before, after)
	if err != nil || !delta.Observed || delta.Unexpected != 0 {
		t.Fatalf("zero-restart observation = %+v, err=%v", delta, err)
	}
}

func TestDiffPodRestartsCapturesOOMKilledAndPanic(t *testing.T) {
	before, after := restartSnapshots()
	server := after.Pods["server-uid"]
	server.Containers["main"] = ContainerRestartState{RestartCount: 1, Reason: "OOMKilled", FinishedAt: after.ObservedAt}
	after.Pods["server-uid"] = server
	shard := after.Pods["shard-0-uid"]
	shard.Containers["main"] = ContainerRestartState{RestartCount: 2, Reason: "Error", FinishedAt: after.ObservedAt}
	after.Pods["shard-0-uid"] = shard
	delta, err := diffPodRestarts(context.Background(), restartLogRunner{logsByPod: map[string]string{"shard-0": "goroutine 1\npanic: load fixture failure"}}, before, after)
	if err != nil {
		t.Fatal(err)
	}
	if delta.Unexpected != 3 || delta.OOMKilled != 1 || delta.Panics != 1 || len(delta.RestartedContainers) != 2 {
		t.Fatalf("restart delta = %+v", delta)
	}
}

func TestDiffPodRestartsFailsClosedWithoutPreviousLogs(t *testing.T) {
	before, after := restartSnapshots()
	server := after.Pods["server-uid"]
	server.Containers["main"] = ContainerRestartState{RestartCount: 1, Reason: "Error"}
	after.Pods["server-uid"] = server
	if _, err := diffPodRestarts(context.Background(), restartLogRunner{err: errors.New("previous logs unavailable")}, before, after); err == nil {
		t.Fatal("missing panic evidence passed")
	}
}
