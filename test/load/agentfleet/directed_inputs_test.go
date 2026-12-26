package agentfleet

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"
)

func validDirectedBindings() (DirectedPodBinding, DirectedPodBinding) {
	a := DirectedPodBinding{EndpointID: "server-a", PodName: "server-pod-a", PodUID: "uid-a", OwnerInstance: "owner-a", TargetRefSHA256: DirectedTargetRefSHA256("e2e-directed-load", ExpectedNamespace, "server-pod-a", "uid-a")}
	b := DirectedPodBinding{EndpointID: "server-b", PodName: "server-pod-b", PodUID: "uid-b", OwnerInstance: "owner-b", TargetRefSHA256: DirectedTargetRefSHA256("e2e-directed-load", ExpectedNamespace, "server-pod-b", "uid-b")}
	return a, b
}

func TestPrepareDirectedRunInputs(t *testing.T) {
	full, err := GenerateFleet(validCapturedShape(), "e2e-directed-load", "org:e2e")
	if err != nil {
		t.Fatal(err)
	}
	identity := Identity{TenantID: "org:e2e", ClusterID: full.Clusters[0].ID, ClientID: "client-a", ClientSecret: "secret", TokenURL: "https://auth.example/token", ControlPlane: "https://" + ExpectedAgentIngress}
	bindingA, bindingB := validDirectedBindings()
	inputs, err := PrepareDirectedRunInputs(t.TempDir(), full, []Identity{identity}, bindingA, bindingB, strings.Repeat("c", 40), "sha256:"+strings.Repeat("d", 64), time.Now().UTC().Add(5*time.Minute))
	if err != nil {
		t.Fatalf("valid directed inputs rejected: %v", err)
	}
	if len(inputs.FilteredFixture.Clusters) != 1 || len(inputs.FilteredFixture.Instances) != 50 || len(inputs.FilteredFixture.Dataset.Agents) != 100 {
		t.Fatalf("filtered fixture lost release/selection invariants")
	}
	if err := ValidateDirectedEndpointPair(inputs.EndpointA, inputs.EndpointB, time.Now().UTC()); err != nil {
		t.Fatalf("generated mapping pair rejected: %v", err)
	}
	for _, path := range []string{inputs.EndpointAPath, inputs.EndpointBPath} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte("secret")) || bytes.Contains(raw, []byte("tokenUrl")) {
			t.Fatalf("mapping contains secret-shaped input: %s", path)
		}
	}
	if inputs.DatasetSHA256 == "" || inputs.mappingDigests()["server-a"] == inputs.mappingDigests()["server-b"] {
		t.Fatal("raw dataset/mapping digests are missing or not distinct")
	}
}

func TestPrepareDirectedRunInputsRejectsInvalidIdentityAndBindings(t *testing.T) {
	full, err := GenerateFleet(validCapturedShape(), "e2e-directed-load", "org:e2e")
	if err != nil {
		t.Fatal(err)
	}
	bindingA, bindingB := validDirectedBindings()
	identity := Identity{TenantID: "org:e2e", ClusterID: full.Clusters[0].ID, ClientID: "client-a", ClientSecret: "secret", TokenURL: "https://auth.example/token", ControlPlane: "https://production.example"}
	if _, err := PrepareDirectedRunInputs(t.TempDir(), full, []Identity{identity}, bindingA, bindingB, strings.Repeat("c", 40), "sha256:"+strings.Repeat("d", 64), time.Now().UTC().Add(time.Minute)); err == nil {
		t.Fatal("non-disposable identity passed")
	}
	identity.ControlPlane = "https://" + ExpectedAgentIngress
	bindingB.OwnerInstance = bindingA.OwnerInstance
	if _, err := PrepareDirectedRunInputs(t.TempDir(), full, []Identity{identity}, bindingA, bindingB, strings.Repeat("c", 40), "sha256:"+strings.Repeat("d", 64), time.Now().UTC().Add(time.Minute)); err == nil {
		t.Fatal("shared owner identity passed")
	}
}
