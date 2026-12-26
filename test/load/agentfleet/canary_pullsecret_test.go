package agentfleet

import (
	"encoding/json"
	"testing"
)

func TestSecretForNamespacePreservesDataWithoutClusterMetadata(t *testing.T) {
	raw := []byte(`{"apiVersion":"v1","kind":"Secret","type":"kubernetes.io/dockerconfigjson","metadata":{"name":"harbor-docker-pull","namespace":"inari-e2e","uid":"old-uid","resourceVersion":"123","creationTimestamp":"2026-01-01T00:00:00Z","annotations":{"argocd.argoproj.io/tracking-id":"old"}},"data":{".dockerconfigjson":"secret-bytes"}}`)
	updated, err := secretForNamespace(raw, "run-canary")
	if err != nil {
		t.Fatal(err)
	}
	var secret map[string]any
	if err := json.Unmarshal(updated, &secret); err != nil {
		t.Fatal(err)
	}
	metadata := secret["metadata"].(map[string]any)
	if metadata["namespace"] != "run-canary" {
		t.Fatalf("namespace = %v", metadata["namespace"])
	}
	for _, key := range []string{"uid", "resourceVersion", "creationTimestamp", "annotations"} {
		if _, ok := metadata[key]; ok {
			t.Fatalf("cluster metadata %q was retained", key)
		}
	}
	data := secret["data"].(map[string]any)
	if data[".dockerconfigjson"] != "secret-bytes" {
		t.Fatal("secret data changed")
	}
	if secret["type"] != "kubernetes.io/dockerconfigjson" {
		t.Fatalf("secret type = %v", secret["type"])
	}
}

func TestSecretForNamespaceRejectsEmptyNamespace(t *testing.T) {
	if _, err := secretForNamespace([]byte(`{"metadata":{}}`), ""); err == nil {
		t.Fatal("empty namespace passed")
	}
}
