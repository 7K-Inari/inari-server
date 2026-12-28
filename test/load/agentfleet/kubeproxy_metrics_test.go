package agentfleet

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

const kubeproxyFixtureResource = `service_name="inari-kubeproxy",service_version="test",service_instance_id="pod-a",deployment_environment_name="ci"`

func kubeproxyHistogramFixture(name string, boundaries []float64, applicationLabels string) string {
	var body strings.Builder
	fmt.Fprintf(&body, "# HELP %s canonical test histogram\n# TYPE %s histogram\n", name, name)
	for _, boundary := range boundaries {
		fmt.Fprintf(&body, "%s_bucket{%s,%s,le=%q} 1\n", name, kubeproxyFixtureResource, applicationLabels, fmt.Sprint(boundary))
	}
	fmt.Fprintf(&body, "%s_bucket{%s,%s,le=\"+Inf\"} 1\n", name, kubeproxyFixtureResource, applicationLabels)
	fmt.Fprintf(&body, "%s_sum{%s,%s} 0.01\n%s_count{%s,%s} 1\n", name, kubeproxyFixtureResource, applicationLabels, name, kubeproxyFixtureResource, applicationLabels)
	return body.String()
}

func validKubeproxyScrape() string {
	return kubeproxyHistogramFixture("inari_kubeproxy_request_duration_seconds", canonicalAPIHTTPSecondsV1,
		`http_request_method="_OTHER",http_route="/api/v1/tenants/{org}/clusters/{id}/proxy",result="success",error_type="none"`) +
		kubeproxyHistogramFixture("inari_kubeproxy_connection_open_duration_seconds", canonicalKubeproxyOpenSecondsV1,
			`result="success",reason="none"`) +
		`# HELP inari_kubeproxy_connections_active current connections
# TYPE inari_kubeproxy_connections_active gauge
inari_kubeproxy_connections_active{` + kubeproxyFixtureResource + `} 0
# HELP inari_kubeproxy_tunnel_sessions_active current sessions
# TYPE inari_kubeproxy_tunnel_sessions_active gauge
inari_kubeproxy_tunnel_sessions_active{` + kubeproxyFixtureResource + `} 1
# HELP inari_kubeproxy_connection_events_total connection events
# TYPE inari_kubeproxy_connection_events_total counter
inari_kubeproxy_connection_events_total{` + kubeproxyFixtureResource + `,event="open",result="success",reason="none"} 1
# HELP inari_kubeproxy_relayed_bytes_total relayed bytes
# TYPE inari_kubeproxy_relayed_bytes_total counter
inari_kubeproxy_relayed_bytes_total{` + kubeproxyFixtureResource + `,direction="upstream"} 128
inari_kubeproxy_relayed_bytes_total{` + kubeproxyFixtureResource + `,direction="downstream"} 256
# HELP inari_kubeproxy_tunnel_session_events_total session events
# TYPE inari_kubeproxy_tunnel_session_events_total counter
inari_kubeproxy_tunnel_session_events_total{` + kubeproxyFixtureResource + `,event="register",result="success"} 1
# HELP inari_kubeproxy_tunnel_heartbeat_failures_total heartbeat failures
# TYPE inari_kubeproxy_tunnel_heartbeat_failures_total counter
inari_kubeproxy_tunnel_heartbeat_failures_total{` + kubeproxyFixtureResource + `,reason="timeout"} 1
# HELP go_goroutines goroutines
# TYPE go_goroutines gauge
go_goroutines{` + kubeproxyFixtureResource + `} 5
# HELP process_cpu_seconds_total process CPU
# TYPE process_cpu_seconds_total counter
process_cpu_seconds_total{` + kubeproxyFixtureResource + `} 0.5
`
}

func TestKubeproxyMetricScrapeValidatesCanonicalEvidence(t *testing.T) {
	evidence, err := parseKubeproxyMetricScrape(strings.NewReader(validKubeproxyScrape()))
	if err != nil {
		t.Fatal(err)
	}
	if evidence.Status != KubeproxyExecuted || evidence.Evaluation != KubeproxyMeasurementOnly {
		t.Fatalf("evidence status/evaluation = %s/%s", evidence.Status, evidence.Evaluation)
	}
	if evidence.Recovery == nil || evidence.Recovery.Status != KubeproxyNotRun || evidence.Recovery.RTOSeconds != nil || evidence.Recovery.Reason == "" {
		t.Fatalf("scrape-only recovery evidence = %+v, want explicit NOT_RUN", evidence.Recovery)
	}
	if evidence.ResourceIdentity["service_name"] != "inari-kubeproxy" || evidence.ResourceIdentity["service_instance_id"] != "pod-a" {
		t.Fatalf("resource identity = %v", evidence.ResourceIdentity)
	}
	if evidence.RequestObservations != 1 || evidence.RequestSuccessObservations != 1 || evidence.OpenObservations != 1 || evidence.OpenSuccessObservations != 1 {
		t.Fatalf("request/open observations = %+v", evidence)
	}
	if evidence.ActiveConnections != 0 || evidence.ActiveSessions != 1 {
		t.Fatalf("active state = %v/%v", evidence.ActiveConnections, evidence.ActiveSessions)
	}
	if evidence.RelayedBytes["upstream"] != 128 || evidence.RelayedBytes["downstream"] != 256 || evidence.HeartbeatFailures["timeout"] != 1 {
		t.Fatalf("byte/heartbeat evidence = %v/%v", evidence.RelayedBytes, evidence.HeartbeatFailures)
	}
	if evidence.ConnectionEvents["open|success|none"] != 1 || evidence.SessionEvents["register|success"] != 1 {
		t.Fatalf("event evidence = %v/%v", evidence.ConnectionEvents, evidence.SessionEvents)
	}
	if evidence.Series.Runtime != 2 || evidence.Series.Total != evidence.Series.Custom+2 || evidence.Series.Limit != 5000 || evidence.Series.RuntimeReserve != 256 {
		t.Fatalf("series evidence = %+v", evidence.Series)
	}
	for name, want := range map[string][]float64{
		"inari_kubeproxy_request_duration_seconds":         canonicalAPIHTTPSecondsV1,
		"inari_kubeproxy_connection_open_duration_seconds": canonicalKubeproxyOpenSecondsV1,
	} {
		if got := evidence.Histograms[name].Buckets; !reflect.DeepEqual(got, want) {
			t.Errorf("%s buckets = %v, want %v", name, got, want)
		}
	}
}

func TestKubeproxyMetricScrapeRejectsInvalidContracts(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "wrong type", body: strings.Replace(validKubeproxyScrape(), "# TYPE inari_kubeproxy_tunnel_sessions_active gauge", "# TYPE inari_kubeproxy_tunnel_sessions_active counter", 1)},
		{name: "wrong bucket", body: strings.Replace(validKubeproxyScrape(), `le="0.005"`, `le="0.006"`, 1)},
		{name: "raw method", body: strings.Replace(validKubeproxyScrape(), `http_request_method="_OTHER"`, `http_request_method="PROPFIND"`, 1)},
		{name: "identity label", body: strings.Replace(validKubeproxyScrape(), `direction="upstream"`, `cluster_id="raw-cluster"`, 1)},
		{name: "wrong resource", body: strings.Replace(validKubeproxyScrape(), `service_name="inari-kubeproxy"`, `service_name="inari-server"`, 1)},
		{name: "inconsistent resource identity", body: strings.Replace(validKubeproxyScrape(), `service_instance_id="pod-a"`, `service_instance_id="pod-b"`, 1)},
		{name: "legacy family", body: validKubeproxyScrape() + "# TYPE inari_kubeproxy_connections_total counter\ninari_kubeproxy_connections_total{" + kubeproxyFixtureResource + `,result="open"} 1
`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseKubeproxyMetricScrape(strings.NewReader(tc.body)); err == nil {
				t.Fatal("invalid kubeproxy scrape passed")
			}
		})
	}
}

func TestKubeproxyMetricScrapeRejectsRuntimeBudgetExcess(t *testing.T) {
	var body strings.Builder
	body.WriteString(validKubeproxyScrape())
	for i := 0; i < 257; i++ {
		fmt.Fprintf(&body, "go_goroutines{service_name=\"inari-kubeproxy\",service_version=\"test\",service_instance_id=\"pod-%d\",deployment_environment_name=\"ci\"} 1\n", i)
	}
	if _, err := parseKubeproxyMetricScrape(strings.NewReader(body.String())); err == nil {
		t.Fatal("runtime series beyond the 256 reserve passed")
	}
}

func TestCanonicalKubeproxyQueriesAreMeasurementOnly(t *testing.T) {
	want := map[string]string{
		"query-kubeproxy-open-p95":       `histogram_quantile(0.95, sum(rate(inari_kubeproxy_connection_open_duration_seconds_bucket{service_name="inari-kubeproxy"}[5m])) by (le))`,
		"query-kubeproxy-active":         `max(inari_kubeproxy_connections_active{service_name="inari-kubeproxy"})`,
		"query-kubeproxy-heartbeat-rate": `sum(rate(inari_kubeproxy_tunnel_heartbeat_failures_total{service_name="inari-kubeproxy"}[5m]))`,
	}
	if len(canonicalKubeproxyQueries) != len(want) {
		t.Fatalf("kubeproxy queries = %d, want %d", len(canonicalKubeproxyQueries), len(want))
	}
	for _, query := range canonicalKubeproxyQueries {
		if query.expression != want[query.id] {
			t.Errorf("%s expression = %q, want %q", query.id, query.expression, want[query.id])
		}
		if !strings.Contains(query.expression, `service_name="inari-kubeproxy"`) || strings.Contains(query.expression, "0.999") || strings.Contains(query.expression, "99.9") {
			t.Errorf("%s is not measurement-only kubeproxy evidence: %s", query.id, query.expression)
		}
	}
}

func TestKubeproxyRecoveryEvidenceRequiresRealRTOOrNotRunReason(t *testing.T) {
	disrupted := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	restored := disrupted.Add(12500 * time.Millisecond)
	executed, err := NewKubeproxyRecoveryEvidence(KubeproxyExecuted, &disrupted, &restored, "")
	if err != nil || executed.RTOSeconds == nil || *executed.RTOSeconds != 12.5 {
		t.Fatalf("executed recovery = %+v, err=%v", executed, err)
	}
	equal := disrupted
	zeroRTO, err := NewKubeproxyRecoveryEvidence(KubeproxyExecuted, &disrupted, &equal, "")
	if err != nil || zeroRTO.RTOSeconds == nil || *zeroRTO.RTOSeconds != 0 {
		t.Fatalf("timestamp-derived zero RTO = %+v, err=%v", zeroRTO, err)
	}
	notRun, err := NewKubeproxyRecoveryEvidence(KubeproxyNotRun, nil, nil, "authorized environment unavailable")
	if err != nil || notRun.RTOSeconds != nil || notRun.Reason == "" {
		t.Fatalf("NOT_RUN recovery = %+v, err=%v", notRun, err)
	}
	var zeroTime time.Time
	for _, tc := range []struct {
		status              string
		disrupted, restored *time.Time
		reason              string
	}{
		{status: KubeproxyExecuted},
		{status: KubeproxyExecuted, disrupted: &disrupted},
		{status: KubeproxyExecuted, restored: &restored},
		{status: KubeproxyExecuted, disrupted: &zeroTime, restored: &restored},
		{status: KubeproxyExecuted, disrupted: &restored, restored: &disrupted},
		{status: KubeproxyNotRun, disrupted: &disrupted, restored: &restored, reason: "authorized environment unavailable"},
		{status: KubeproxyNotRun},
		{status: "PASS", disrupted: &disrupted, restored: &restored},
	} {
		if _, err := NewKubeproxyRecoveryEvidence(tc.status, tc.disrupted, tc.restored, tc.reason); err == nil {
			t.Errorf("invalid recovery passed: %+v", tc)
		}
	}
}

func TestServiceMetricEvidenceKubeproxyIsOptionalAndBackwardCompatible(t *testing.T) {
	var old ServiceMetricEvidence
	if err := json.Unmarshal([]byte(`{"queries":{}}`), &old); err != nil {
		t.Fatal(err)
	}
	if old.Kubeproxy != nil {
		t.Fatal("old manifest fabricated kubeproxy evidence")
	}
	recovery, err := NewKubeproxyRecoveryEvidence(KubeproxyNotRun, nil, nil, "authorized environment unavailable")
	if err != nil {
		t.Fatal(err)
	}
	old.Kubeproxy = &KubeproxyMetricEvidence{Status: KubeproxyExecuted, Evaluation: KubeproxyMeasurementOnly, Recovery: &recovery}
	raw, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "NOT_RUN") || !strings.Contains(text, "measurement_only") || strings.Contains(text, "rtoSeconds") || strings.Contains(text, "0.999") {
		t.Fatalf("optional kubeproxy evidence JSON = %s", text)
	}
}
