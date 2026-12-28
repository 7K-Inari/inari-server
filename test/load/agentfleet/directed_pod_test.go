package agentfleet

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

type fakePodRunner struct {
	podJSON string
	rsJSON  string
	calls   []string
}

func (f *fakePodRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	call := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, call)
	switch {
	case strings.Contains(call, "get pod"):
		return f.podJSON, nil
	case strings.Contains(call, "get replicaset"):
		return f.rsJSON, nil
	default:
		return "", fmt.Errorf("unexpected command %s", call)
	}
}

func fakePodJSON(uid string) string {
	return fmt.Sprintf(`{
		"metadata":{"name":"server-pod-a","uid":%q,"ownerReferences":[{"kind":"ReplicaSet","name":"inari-server-rs"}]},
		"spec":{"containers":[{"name":"server","env":[{"name":"INARI_AGENT_INSTANCE_ID","valueFrom":{"fieldRef":{"fieldPath":"metadata.uid"}}}],"ports":[{"name":"http","containerPort":8080},{"name":"metrics","containerPort":9090}]}]},
		"containerStatuses":[{"name":"server","ready":true,"containerID":"containerd://server-container","imageID":"ghcr.io/7k-inari/inari-server@sha256:%s"}]
	}`, uid, strings.Repeat("d", 64))
}

func validFakePodRunner() *fakePodRunner {
	return &fakePodRunner{
		podJSON: fakePodJSON("pod-uid-a"),
		rsJSON:  `{"metadata":{"ownerReferences":[{"kind":"Deployment","name":"inari-server"}]}}`,
	}
}

func TestResolveDirectedPodRequiresNamedMetricsPort(t *testing.T) {
	runner := validFakePodRunner()
	runner.podJSON = strings.Replace(runner.podJSON, `"name":"metrics"`, `"name":"other"`, 1)
	if _, err := resolveDirectedPod(context.Background(), runner, "e2e-directed-load", "server-a", "server-pod-a", "sha256:"+strings.Repeat("d", 64)); err == nil {
		t.Fatal("pod without a named private metrics port passed directed evidence setup")
	}
}

func TestResolveDirectedPodBindsIdentityAndDigest(t *testing.T) {
	runner := validFakePodRunner()
	binding, err := resolveDirectedPod(context.Background(), runner, "e2e-directed-load", "server-a", "server-pod-a", "sha256:"+strings.Repeat("d", 64))
	if err != nil {
		t.Fatalf("valid pod binding rejected: %v", err)
	}
	if binding.PodUID != "pod-uid-a" || binding.OwnerInstance != "pod-uid-a" || binding.ContainerID != "containerd://server-container" || binding.HTTPPort != 8080 || binding.MetricsPort != 9090 {
		t.Fatalf("invalid binding %+v", binding)
	}
	if binding.TargetRefSHA256 != DirectedTargetRefSHA256("e2e-directed-load", ExpectedNamespace, "server-pod-a", "pod-uid-a") {
		t.Fatalf("target reference digest mismatch: %+v", binding)
	}
	other := binding
	other.EndpointID = "server-b"
	other.PodUID = "pod-uid-b"
	other.OwnerInstance = "pod-uid-b"
	other.TargetRefSHA256 = DirectedTargetRefSHA256("e2e-directed-load", ExpectedNamespace, "server-pod-b", "pod-uid-b")
	if err := ValidateDirectedBindingPair(binding, other); err != nil {
		t.Fatalf("distinct binding pair rejected: %v", err)
	}
	other.OwnerInstance = binding.OwnerInstance
	if err := ValidateDirectedBindingPair(binding, other); err == nil {
		t.Fatal("shared owner identity passed")
	}
}

func TestResolveDirectedPodRejectsInvalidPodState(t *testing.T) {
	tests := []struct {
		name string
		pod  string
		rs   string
	}{
		{name: "not ready", pod: strings.Replace(fakePodJSON("pod-uid-a"), `"ready":true`, `"ready":false`, 1), rs: `{"metadata":{"ownerReferences":[{"kind":"Deployment","name":"inari-server"}]}}`},
		{name: "wrong digest", pod: strings.Replace(fakePodJSON("pod-uid-a"), strings.Repeat("d", 64), strings.Repeat("e", 64), 1), rs: `{"metadata":{"ownerReferences":[{"kind":"Deployment","name":"inari-server"}]}}`},
		{name: "missing owner identity", pod: strings.Replace(fakePodJSON("pod-uid-a"), `"INARI_AGENT_INSTANCE_ID"`, `"OTHER_ENV"`, 1), rs: `{"metadata":{"ownerReferences":[{"kind":"Deployment","name":"inari-server"}]}}`},
		{name: "missing http port", pod: strings.Replace(fakePodJSON("pod-uid-a"), `"name":"http"`, `"name":"grpc"`, 1), rs: `{"metadata":{"ownerReferences":[{"kind":"Deployment","name":"inari-server"}]}}`},
		{name: "wrong pod owner", pod: strings.Replace(fakePodJSON("pod-uid-a"), `"ReplicaSet"`, `"DaemonSet"`, 1), rs: `{"metadata":{"ownerReferences":[{"kind":"Deployment","name":"inari-server"}]}}`},
		{name: "wrong deployment owner", pod: fakePodJSON("pod-uid-a"), rs: `{"metadata":{"ownerReferences":[{"kind":"Deployment","name":"other"}]}}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			runner := &fakePodRunner{podJSON: test.pod, rsJSON: test.rs}
			if _, err := resolveDirectedPod(context.Background(), runner, "e2e-directed-load", "server-a", "server-pod-a", "sha256:"+strings.Repeat("d", 64)); err == nil {
				t.Fatal("invalid pod state passed")
			}
		})
	}
}

func TestResolveDirectedPodDetectsReplacement(t *testing.T) {
	runner := validFakePodRunner()
	first, err := resolveDirectedPod(context.Background(), runner, "e2e-directed-load", "server-a", "server-pod-a", "sha256:"+strings.Repeat("d", 64))
	if err != nil {
		t.Fatal(err)
	}
	runner.podJSON = fakePodJSON("pod-uid-replacement")
	second, err := resolveDirectedPod(context.Background(), runner, "e2e-directed-load", "server-a", "server-pod-a", "sha256:"+strings.Repeat("d", 64))
	if err != nil {
		t.Fatal(err)
	}
	if first.TargetRefSHA256 == second.TargetRefSHA256 || first.PodUID == second.PodUID {
		t.Fatal("pod replacement was not detected")
	}
}
