package agentfleet

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestCollectPrometheusEvidenceRetainsEveryRequiredQuery(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"status":"success","data":{"result":[{"value":[1,"0.25"]}]}}`)
	}))
	defer server.Close()
	o := &Orchestrator{
		opts:      LiveOptions{Prometheus: &PrometheusClient{Endpoint: server.URL}},
		evidence:  EvidenceStore{ArtifactRoot: t.TempDir(), RunID: "e2e-run-load", ExternalBase: "s3://evidence/agentfleet"},
		artifacts: map[string]ArtifactReference{},
	}
	result := ScenarioResult{ID: "S1"}
	if err := o.collectPrometheusEvidence(context.Background(), "S1", &result); err != nil {
		t.Fatal(err)
	}
	if result.Metrics.OpenFGACheckP99MS != 250 || result.Metrics.OpenFGAListP99MS != 250 || len(o.artifacts) != 6 {
		t.Fatalf("Prometheus metrics/artifacts = %+v/%d", result.Metrics, len(o.artifacts))
	}
	for name, reference := range o.artifacts {
		if err := validateArtifactReference(reference); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := os.Stat(filepath.Join(o.evidence.ArtifactRoot, "raw", "e2e-run-load", "S1", name[len("S1/"):]+".json")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPrometheusScalarRejectsMissingSamples(t *testing.T) {
	if _, err := prometheusScalar([]byte(`{"result":[]}`)); err == nil {
		t.Fatal("missing Prometheus sample passed")
	}
}
