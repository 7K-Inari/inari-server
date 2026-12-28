package agentfleet

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCollectPrometheusEvidenceRetainsEveryRequiredQuery(t *testing.T) {
	var queries []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.Query().Get("query"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"status":"success","data":{"result":[{"value":[1,"0.25"]}]}}`)
	}))
	defer server.Close()
	o := &Orchestrator{
		opts:      LiveOptions{Prometheus: &PrometheusClient{Endpoint: server.URL}},
		evidence:  EvidenceStore{ArtifactRoot: t.TempDir(), RunID: "e2e-run-load", ExternalBase: "s3://evidence/agentfleet"},
		artifacts: map[string]ArtifactReference{},
	}
	result := ScenarioResult{ID: "S2"}
	if err := o.collectPrometheusEvidence(context.Background(), "S2", &result); err != nil {
		t.Fatal(err)
	}
	if result.Metrics.OpenFGACheckP99MS != 250 || result.Metrics.OpenFGAListP99MS != 250 || len(o.artifacts) < 6 {
		t.Fatalf("Prometheus metrics/artifacts = %+v/%d", result.Metrics, len(o.artifacts))
	}
	for _, query := range []string{
		`max(inari_agent_sessions_active{service_name="inari-server"})`,
		`inari_agent_command_roundtrip_duration_seconds_count`,
		`inari_agent_sync_duration_seconds_count`,
	} {
		found := false
		for _, got := range queries {
			if strings.Contains(got, query) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("canonical service query %q was not collected", query)
		}
	}
	for _, name := range []string{
		"S2/prometheus-query-global-agent-sessions-max",
		"S2/prometheus-query-agent-command-availability",
		"S2/prometheus-query-agent-ingestion-availability",
	} {
		if _, ok := o.artifacts[name]; !ok {
			t.Errorf("canonical query artifact %s is missing", name)
		}
	}
	for _, query := range queries {
		if strings.Contains(query, "grpc_server_handling_seconds") && !strings.Contains(query, "grpc_server_handling_seconds_bucket") {
			t.Fatalf("OpenFGA p99 query does not select histogram buckets: %s", query)
		}
	}
	for name, reference := range o.artifacts {
		if err := validateArtifactReference(reference); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := os.Stat(filepath.Join(o.evidence.ArtifactRoot, "raw", "e2e-run-load", "S2", name[len("S2/"):]+".json")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCollectPrometheusEvidenceRetainsEmptyOptionalEvidence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query().Get("query")
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(query, "ownership_convergence") || strings.Contains(query, "outbox_delivery_last_success") {
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"result":[]}}`)
			return
		}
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
	for _, id := range []string{"evidence-ownership-convergence-p95", "evidence-outbox-last-success-staleness"} {
		samples, ok := result.ServiceMetricEvidence.Queries[id]
		if !ok || samples == nil || len(samples) != 0 {
			t.Errorf("optional evidence %s = %#v, present=%v; want retained empty vector", id, samples, ok)
		}
		if _, ok := o.artifacts["S1/prometheus-"+id]; !ok {
			t.Errorf("empty optional raw artifact %s was not retained", id)
		}
	}
}

func TestCanonicalServiceQueryStructure(t *testing.T) {
	for _, query := range canonicalServiceQueries {
		if want := strings.HasPrefix(query.id, "evidence-"); query.allowEmpty != want {
			t.Errorf("%s allowEmpty = %v, want %v for optional evidence only", query.id, query.allowEmpty, want)
		}
		if !strings.Contains(query.expression, `service_name="inari-server"`) {
			t.Errorf("%s is not server-scoped: %s", query.id, query.expression)
		}
		if strings.Contains(query.expression, "avg(") || strings.Contains(query.expression, "sessions_local") {
			t.Errorf("%s uses a forbidden aggregation/local diagnostic: %s", query.id, query.expression)
		}
		switch query.id {
		case "query-global-agent-sessions-max":
			if query.expression != `max(inari_agent_sessions_active{service_name="inari-server"})` || strings.Contains(query.expression, "sum(") {
				t.Errorf("global session query is not max-only: %s", query.expression)
			}
		case "query-command-ack-p95", "query-command-ack-p99":
			for _, want := range []string{"_bucket", "histogram_quantile", "by (le, operation)", `stage="total"`} {
				if !strings.Contains(query.expression, want) {
					t.Errorf("%s missing %q: %s", query.id, want, query.expression)
				}
			}
		case "query-event-delivery-p95", "evidence-ownership-convergence-p95":
			if !strings.Contains(query.expression, "_bucket") || !strings.Contains(query.expression, "by (le,") {
				t.Errorf("%s does not aggregate histogram buckets: %s", query.id, query.expression)
			}
		}
	}
	if got := serviceQueriesForScenario("S2"); len(got) != len(canonicalServiceQueries) {
		t.Fatalf("S2 canonical/evidence queries = %d, want %d", len(got), len(canonicalServiceQueries))
	}
	for _, scenario := range []string{"S1", "S3", "S4", "S5"} {
		for _, query := range serviceQueriesForScenario(scenario) {
			if query.id == "query-agent-command-availability" || query.id == "query-command-ack-p95" || query.id == "query-command-ack-p99" {
				t.Errorf("command-only query %s unexpectedly assigned to %s", query.id, scenario)
			}
		}
	}
}

func TestPrometheusVectorRetainsLabelsAndRejectsInvalidSamples(t *testing.T) {
	raw := []byte(`{"result":[{"metric":{"operation":"resync","handler":"notifications","cluster_id":"forbidden"},"value":[1,"0.25"]},{"metric":{"operation":"invoke_action"},"value":[1,"0.5"]}]}`)
	samples, err := prometheusVector(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(samples) != 2 || samples[0].Labels["operation"] != "resync" || samples[0].Labels["handler"] != "notifications" || samples[1].Labels["operation"] != "invoke_action" {
		t.Fatalf("vector samples = %+v", samples)
	}
	if _, ok := samples[0].Labels["cluster_id"]; ok {
		t.Fatal("forbidden identity label reached sanitized evidence")
	}
	for _, invalid := range []string{`{"result":[]}`, `{"result":[{"value":[1,"NaN"]}]}`, `{"result":[{"value":[1,"+Inf"]}]}`} {
		if _, err := prometheusVector([]byte(invalid)); err == nil {
			t.Errorf("invalid vector %s passed", invalid)
		}
	}
	for _, invalid := range []string{`{"result":null}`, `{"result":[{"value":[1,"NaN"]}]}`, `{"result":[{"value":[1,"+Inf"]}]}`} {
		if _, err := prometheusVectorAllowEmpty([]byte(invalid)); err == nil {
			t.Errorf("invalid optional vector %s passed", invalid)
		}
	}
}

func TestGlobalSessionComparisonUsesMaxAndRejectsMismatch(t *testing.T) {
	comparison, err := compareGlobalSessionSamples([]ServiceMetricSample{{Value: 100}, {Value: 200}}, 200)
	if err != nil || !comparison.Matches || comparison.MetricMax != 200 {
		t.Fatalf("matching max comparison = %+v, err=%v", comparison, err)
	}
	comparison, err = compareGlobalSessionSamples([]ServiceMetricSample{{Value: 199}}, 200)
	if err != nil || comparison.Matches {
		t.Fatalf("mismatched DB/global comparison passed: %+v, err=%v", comparison, err)
	}
	if _, err := compareGlobalSessionSamples(nil, 0); err == nil {
		t.Fatal("missing global sample became a healthy zero")
	}
}

func TestPrometheusScalarRejectsMissingSamples(t *testing.T) {
	if _, err := prometheusScalar([]byte(`{"result":[]}`)); err == nil {
		t.Fatal("missing Prometheus sample passed")
	}
}
