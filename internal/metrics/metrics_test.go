package metrics

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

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
	httpRequestDuration.Record(ctx, time.Millisecond.Seconds())
	httpActiveRequests.Add(ctx, 1)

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
