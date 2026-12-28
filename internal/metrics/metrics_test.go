package metrics

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/db"
	io_prometheus_client "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

func scrapeMetricFamilies(t *testing.T, h http.Handler) map[string]*io_prometheus_client.MetricFamily {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics status = %d, want 200", rec.Code)
	}
	parser := expfmt.NewTextParser(model.LegacyValidation)
	families, err := parser.TextToMetricFamilies(strings.NewReader(rec.Body.String()))
	if err != nil {
		t.Fatalf("parse scrape: %v", err)
	}
	return families
}

func newTestMetricsHandler(t *testing.T) http.Handler {
	t.Helper()
	h, shutdown, err := New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := shutdown(context.Background()); err != nil {
			t.Errorf("metrics shutdown: %v", err)
		}
	})
	return h
}

func TestAgentSessionSnapshotsAreObservableAndInvalidGlobalIsOmitted(t *testing.T) {
	state := &AgentSessionMetricsState{}
	h, shutdown, err := New(Config{AgentSessions: state})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := shutdown(context.Background()); err != nil {
			t.Errorf("metrics shutdown: %v", err)
		}
	}()

	state.PublishLocal(3)
	families := scrapeMetricFamilies(t, h)
	local := families["inari_agent_sessions_local"]
	if local == nil || len(local.GetMetric()) != 1 {
		t.Fatalf("local sessions family = %+v, want one sample", local)
	}
	if got := local.GetMetric()[0].GetGauge().GetValue(); got != 3 {
		t.Fatalf("local sessions = %v, want 3", got)
	}
	if families["inari_agent_sessions_active"] != nil {
		t.Fatal("global sessions emitted before the first valid DB poll")
	}

	state.PublishGlobal(7, true)
	families = scrapeMetricFamilies(t, h)
	active := families["inari_agent_sessions_active"]
	if active == nil || active.GetType().String() != "GAUGE" {
		t.Fatalf("active sessions family = %+v, want observable gauge", active)
	}
	if got := active.GetMetric()[0].GetGauge().GetValue(); got != 7 {
		t.Fatalf("global sessions = %v, want 7", got)
	}
	if families["inari_agent_sessions_active_total"] != nil {
		t.Fatal("legacy active-session UpDownCounter alias is still emitted")
	}

	state.PublishGlobal(0, false)
	families = scrapeMetricFamilies(t, h)
	if families["inari_agent_sessions_active"] != nil {
		t.Fatal("invalid global DB snapshot was exported instead of omitted")
	}
	state.PublishGlobal(4, true)
	if got := scrapeMetricFamilies(t, h)["inari_agent_sessions_active"].GetMetric()[0].GetGauge().GetValue(); got != 4 {
		t.Fatalf("recovered global sessions = %v, want 4", got)
	}
}

func TestAgentSessionInvalidationNeverPublishesValidZero(t *testing.T) {
	state := &AgentSessionMetricsState{}
	state.PublishGlobal(7, true)
	start := make(chan struct{})
	done := make(chan struct{})
	fail := make(chan string, 1)
	go func() {
		defer close(done)
		<-start
		for range 100000 {
			state.PublishGlobal(7, true)
			state.PublishGlobal(0, false)
		}
	}()
	go func() {
		<-start
		for {
			select {
			case <-done:
				return
			default:
				if count, valid := state.globalSnapshot(); valid && count == 0 {
					select {
					case fail <- "valid zero exposed during DB invalidation":
					default:
					}
					return
				}
			}
		}
	}()
	close(start)
	select {
	case problem := <-fail:
		t.Fatal(problem)
	case <-done:
	}
}

func TestStandardRuntimeCollectorsAreServerOptInAndWithinReserve(t *testing.T) {
	plain := newTestMetricsHandler(t)
	plainFamilies := scrapeMetricFamilies(t, plain)
	for _, name := range []string{"go_goroutines", "process_cpu_seconds_total"} {
		if plainFamilies[name] != nil {
			t.Errorf("default New() unexpectedly emitted runtime family %s", name)
		}
	}

	h, shutdown, err := New(Config{
		ServiceName: "inari-server", ServiceVersion: "1.2.3", ServiceInstanceID: "pod-uid-123",
		DeploymentEnvironment: "ci", RuntimeMetricsEnabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := shutdown(context.Background()); err != nil {
			t.Errorf("metrics shutdown: %v", err)
		}
	}()
	families := scrapeMetricFamilies(t, h)
	series := 0
	for name, family := range families {
		if !strings.HasPrefix(name, "go_") && !strings.HasPrefix(name, "process_") {
			continue
		}
		series += len(family.Metric)
		for _, sample := range family.Metric {
			labels := map[string]string{}
			for _, label := range sample.Label {
				labels[label.GetName()] = label.GetValue()
			}
			for key, want := range map[string]string{
				"service_name": "inari-server", "service_version": "1.2.3",
				"service_instance_id": "pod-uid-123", "deployment_environment_name": "ci",
			} {
				if labels[key] != want {
					t.Errorf("%s %s = %q, want %q", name, key, labels[key], want)
				}
			}
		}
	}
	for _, name := range []string{"go_goroutines", "process_cpu_seconds_total"} {
		if families[name] == nil {
			t.Errorf("server runtime family %s is missing", name)
		}
	}
	if series == 0 || series > 512 {
		t.Fatalf("standard runtime series = %d, want 1..512", series)
	}
	if total := series + 2477; total > 5000 {
		t.Fatalf("runtime plus catalog custom estimate = %d series, exceeds 5000", total)
	}
}

func TestHandlerResourceIdentityAndCanonicalBuckets(t *testing.T) {
	t.Setenv("OTEL_SERVICE_NAME", "inari-server")
	t.Setenv("OTEL_SERVICE_VERSION", "1.2.3")
	t.Setenv("INARI_AGENT_INSTANCE_ID", "pod-uid-123")
	t.Setenv("INARI_DEPLOYMENT_ENVIRONMENT", "e2e")
	h := newTestMetricsHandler(t)
	ObserveFGACheck(context.Background(), 5*time.Millisecond, ResultAllowed, false)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		`service_name="inari-server"`,
		`service_version="1.2.3"`,
		`service_instance_id="pod-uid-123"`,
		`deployment_environment_name="e2e"`,
		`le="0.005"`, `le="0.01"`, `le="0.025"`, `le="0.05"`, `le="0.1"`,
		`le="0.25"`, `le="0.5"`, `le="1"`, `le="2"`, `le="5"`, `le="10"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q", want)
		}
	}
	for _, forbidden := range []string{"k8s_pod_name", "org=", "cluster=", "tenant="} {
		if strings.Contains(body, forbidden) {
			t.Errorf("metrics output contains forbidden resource/identity label %q", forbidden)
		}
	}
}

func TestHandlerResourceIdentityOnEveryCustomSeriesQA(t *testing.T) {
	t.Setenv("OTEL_SERVICE_NAME", "inari-server")
	t.Setenv("OTEL_SERVICE_VERSION", "1.2.3")
	t.Setenv("INARI_AGENT_INSTANCE_ID", "pod-uid-123")
	t.Setenv("INARI_DEPLOYMENT_ENVIRONMENT", "e2e")
	h := newTestMetricsHandler(t)
	ctx := context.Background()
	RecordCacheOp(ctx, CachePEP, "memory", OpGet, ResultHit)
	AgentGatewayMetrics{}.Registration(ctx, "register", time.Millisecond, nil)
	(&PoolMetrics{}).RecordPoolStats(ctx, db.PoolStats{Component: db.ComponentServer, AcquireCount: 1})
	instrumentsMu.RLock()
	httpRequestDuration.Record(ctx, time.Millisecond.Seconds())
	httpActiveRequests.Add(ctx, 1)
	instrumentsMu.RUnlock()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	parser := expfmt.NewTextParser(model.LegacyValidation)
	families, err := parser.TextToMetricFamilies(strings.NewReader(rec.Body.String()))
	if err != nil {
		t.Fatalf("parse scrape: %v", err)
	}
	expected := map[string]string{
		"service_name":                "inari-server",
		"service_version":             "1.2.3",
		"service_instance_id":         "pod-uid-123",
		"deployment_environment_name": "e2e",
	}
	checked := 0
	for name, family := range families {
		if !strings.HasPrefix(name, "inari_") && !strings.HasPrefix(name, "http_server_") {
			continue
		}
		for _, sample := range family.Metric {
			labels := make(map[string]string, len(sample.Label))
			for _, label := range sample.Label {
				labels[label.GetName()] = label.GetValue()
			}
			for key, want := range expected {
				if got := labels[key]; got != want {
					t.Errorf("%s sample labels %s=%q, want %q (all labels: %v)", name, key, got, want, labels)
				}
			}
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("no custom metric samples checked")
	}
}

func TestHandlerServesOnlyGETMetrics(t *testing.T) {
	h := newTestMetricsHandler(t)
	for _, tc := range []struct {
		method string
		path   string
		want   int
	}{
		{method: "GET", path: "/metrics", want: 200},
		{method: "GET", path: "/", want: 404},
		{method: "GET", path: "/api/v1/tenants/acme", want: 404},
		{method: "POST", path: "/metrics", want: 405},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != tc.want {
			t.Errorf("%s %s status = %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
	}
}

func TestHandlerExposesInstruments(t *testing.T) {
	h := newTestMetricsHandler(t)
	ctx := context.Background()

	RecordCacheOp(ctx, CachePEP, "memory", OpGet, ResultHit)
	RecordCacheOp(ctx, CachePEP, "memory", OpGet, ResultMiss)
	RecordCacheOp(ctx, CacheTenant, "redis", OpGet, ResultError)
	RecordInvalidation(ctx, CachePEP)
	ObserveFGACheck(ctx, 5*time.Millisecond, ResultAllowed, false)
	ObserveFGACheck(ctx, time.Millisecond, ResultDenied, true)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	body := rec.Body.String()

	for _, want := range []string{
		`inari_cache_operations_total{`,
		`cache="pep"`,
		`cache="tenant"`,
		`backend="memory"`,
		`op="get"`,
		`result="hit"`,
		`inari_cache_invalidations_total{`,
		`inari_fga_check_duration_seconds`,
		`inari_fga_check_total{`,
		`cached="true"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics body missing %q\nbody:\n%s", want, body)
		}
	}
}
