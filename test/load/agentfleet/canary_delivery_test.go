package agentfleet

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestCanaryRegistrationLocalityPatchChangesOnlyNamespace(t *testing.T) {
	raw, err := canaryRegistrationLocalityPatch("e2e-v1-reference-test-load-canary")
	if err != nil {
		t.Fatal(err)
	}
	var patch map[string]map[string]string
	if err := json.Unmarshal(raw, &patch); err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]string{
		"data": {"secret-namespace": "e2e-v1-reference-test-load-canary"},
	}
	if !reflect.DeepEqual(patch, want) {
		t.Fatalf("patch = %#v, want %#v", patch, want)
	}
}

func TestCanaryObserverPodNameSelectsOnlyExactReadyObserver(t *testing.T) {
	raw := []byte(`{"items":[
		{"metadata":{"name":"released-agent"},"spec":{"containers":[{"name":"manager","image":"ghcr.io/example/agent:released"}]},"status":{"phase":"Running","containerStatuses":[{"name":"manager","ready":true}]}},
		{"metadata":{"name":"observer-terminating","deletionTimestamp":"2026-12-26T08:54:00Z"},"spec":{"containers":[{"name":"manager","image":"harbor.example/observer:locked"}]},"status":{"phase":"Running","containerStatuses":[{"name":"manager","ready":true}]}},
		{"metadata":{"name":"observer-not-ready"},"spec":{"containers":[{"name":"manager","image":"harbor.example/observer:locked"}]},"status":{"phase":"Running","containerStatuses":[{"name":"manager","ready":false}]}},
		{"metadata":{"name":"observer-ready"},"spec":{"containers":[{"name":"manager","image":"harbor.example/observer:locked"}]},"status":{"phase":"Running","containerStatuses":[{"name":"manager","ready":true}]}}
	]}`)
	got, err := canaryObserverPodName(raw, "harbor.example/observer:locked")
	if err != nil {
		t.Fatal(err)
	}
	if got != "observer-ready" {
		t.Fatalf("selected pod = %q", got)
	}
	if _, err := canaryObserverPodName(raw, "harbor.example/observer:other"); err == nil {
		t.Fatal("missing exact observer was accepted")
	}
}

func TestCanaryObserverArgsAreCompleteAndSecretFree(t *testing.T) {
	opts := CanaryOptions{
		AgentControlPlane: "https://" + ExpectedAgentIngress,
		TenantID:          "org:test",
	}
	got := canaryObserverArgs(opts, "e2e-v1-reference-test-load-canary")
	want := []string{
		"--health-probe-bind-address=:8081",
		"--metrics-bind-address=:8080",
		"--control-plane=https://" + ExpectedAgentIngress,
		"--tenant-id=org:test",
		"--namespace=e2e-v1-reference-test-load-canary",
		"--helm-namespaces=e2e-v1-reference-test-load-canary",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("args = %#v, want %#v", got, want)
	}
	joined := strings.Join(got, " ")
	for _, forbidden := range []string{"registration-token", "bootstrap-token", "control-token", "client-secret", "inari-e2e-agent"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("observer args contain %q: %s", forbidden, joined)
		}
	}
}
