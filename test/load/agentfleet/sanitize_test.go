package agentfleet

import (
	"strings"
	"testing"
)

func TestSanitizeArtifactRejectsSecretsAndHighCardinalityLabels(t *testing.T) {
	type labeledMetric struct {
		Labels map[string]string `json:"labels"`
	}
	type secretEnvelope struct {
		ClientSecret string `json:"clientSecret"`
	}
	cases := []any{
		secretEnvelope{ClientSecret: "redacted"},
		labeledMetric{Labels: map[string]string{"cluster_id": "e2e-run-load-c0"}},
		map[string]any{"clientSecret": "redacted"},
		map[string]any{"authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.signature"},
		map[string]any{"metrics": []any{map[string]any{"name": "streams", "labels": map[string]any{"cluster_id": "e2e-run-load-c0"}}}},
		map[string]any{"payload": map[string]any{"raw": "resource dump"}},
	}
	for _, value := range cases {
		if _, err := SanitizeArtifact(value, nil); err == nil {
			t.Fatalf("unsafe artifact passed: %#v", value)
		}
	}
	secret := "mounted-secret"
	if _, err := SanitizeArtifact(map[string]any{"message": secret}, []string{secret}); err == nil {
		t.Fatal("configured secret passed")
	}

	valid := map[string]any{"runId": "e2e-run-load", "agents": []any{map[string]any{"clusterId": "e2e-run-load-c0", "messages": 2}}}
	raw, err := SanitizeArtifact(valid, nil)
	if err != nil || !strings.Contains(string(raw), "clusterId") {
		t.Fatalf("valid per-agent JSON rejected: %s, %v", raw, err)
	}
}
