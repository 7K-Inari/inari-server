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
	t.Setenv("AGENTFLEET_KUBEPROXY_METRICS_URL", "")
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
	if result.ServiceMetricEvidence.Kubeproxy != nil {
		t.Fatal("unconfigured kubeproxy evidence was fabricated")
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

func TestCollectPrometheusEvidenceAssignsKubeproxyScrapeAndQueries(t *testing.T) {
	var queries []string
	prometheus := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.Query().Get("query"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"status":"success","data":{"result":[{"value":[1,"0.25"]}]}}`)
	}))
	defer prometheus.Close()
	scrapes := 0
	metrics := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/metrics" {
			t.Errorf("kubeproxy scrape = %s %s, want GET /metrics", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		scrapes++
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = fmt.Fprint(w, validKubeproxyScrape())
	}))
	defer metrics.Close()
	t.Setenv("AGENTFLEET_KUBEPROXY_METRICS_URL", metrics.URL+"/metrics")
	o := &Orchestrator{
		opts:      LiveOptions{Prometheus: &PrometheusClient{Endpoint: prometheus.URL}},
		evidence:  EvidenceStore{ArtifactRoot: t.TempDir(), RunID: "e2e-run-load", ExternalBase: "s3://evidence/agentfleet"},
		artifacts: map[string]ArtifactReference{},
	}
	result := ScenarioResult{ID: "S2"}
	if err := o.collectPrometheusEvidence(context.Background(), "S2", &result); err != nil {
		t.Fatal(err)
	}
	if scrapes != 1 {
		t.Fatalf("private kubeproxy scrapes = %d, want 1", scrapes)
	}
	evidence := result.ServiceMetricEvidence.Kubeproxy
	if evidence == nil || evidence.Status != KubeproxyExecuted || evidence.Evaluation != KubeproxyMeasurementOnly {
		t.Fatalf("assigned kubeproxy evidence = %+v", evidence)
	}
	if evidence.RequestObservations != 1 || evidence.OpenObservations != 1 || evidence.RelayedBytes["upstream"] != 128 {
		t.Fatalf("kubeproxy scrape observations = %+v", evidence)
	}
	if evidence.Recovery == nil || evidence.Recovery.Status != KubeproxyNotRun || evidence.Recovery.RTOSeconds != nil {
		t.Fatalf("scrape-only recovery = %+v, want NOT_RUN", evidence.Recovery)
	}
	for _, query := range canonicalKubeproxyQueries {
		samples, ok := result.ServiceMetricEvidence.Queries[query.id]
		if !ok || len(samples) != 1 || samples[0].Value != 0.25 {
			t.Errorf("kubeproxy query %s samples = %+v, present=%v", query.id, samples, ok)
		}
		if _, ok := o.artifacts["S2/prometheus-"+query.id]; !ok {
			t.Errorf("kubeproxy query artifact %s is missing", query.id)
		}
		found := false
		for _, expression := range queries {
			if expression == query.expression {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("canonical kubeproxy query %s was not requested", query.id)
		}
	}
}

func TestCollectPrometheusEvidenceRetainsEmptyOptionalEvidence(t *testing.T) {
	t.Setenv("AGENTFLEET_KUBEPROXY_METRICS_URL", "")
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
