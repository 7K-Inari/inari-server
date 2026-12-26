package agentfleet

import (
	"os"
	"strings"
	"testing"
)

func TestDatasetObjectURI(t *testing.T) {
	got, err := datasetObjectURI("s3://bucket/root/", "e2e-run-load")
	if err != nil {
		t.Fatal(err)
	}
	want := "s3://bucket/root/e2e-run-load/dataset.json"
	if got != want {
		t.Fatalf("dataset URI = %q, want %q", got, want)
	}
	for _, invalid := range []string{"https://bucket/root", "s3://bucket/root?token=secret", "s3://user@bucket/root"} {
		if _, err := datasetObjectURI(invalid, "e2e-run-load"); err == nil {
			t.Fatalf("invalid dataset base %q was accepted", invalid)
		}
	}
}

func TestSimulatorManifestUsesVerifiedArtifactDelivery(t *testing.T) {
	raw, err := os.ReadFile("manifests/simulator.yaml")
	if err != nil {
		t.Fatal(err)
	}
	manifest := string(raw)
	for _, required := range []string{
		"name: dataset-fetch",
		"image: ${DATASET_FETCHER_IMAGE}",
		"aws s3 cp \"${DATASET_URI}\" /fixtures/dataset.json",
		"sha256sum -c -",
		"name: agentfleet-dataset",
		"key: AGENTFLEET_DATASET_SHA256",
		"emptyDir: {}",
		"runAsNonRoot: true",
		"automountServiceAccountToken: false",
		"imagePullSecrets:\n        - name: harbor-docker-pull",
		"topologySpreadConstraints:\n        - maxSkew: 1\n          topologyKey: kubernetes.io/hostname",
	} {
		if !strings.Contains(manifest, required) {
			t.Fatalf("simulator manifest missing %q", required)
		}
	}
	if strings.Contains(manifest, "configMap:\n            name: agentfleet-dataset") {
		t.Fatal("dataset is still mounted through a size-bounded ConfigMap")
	}
}
