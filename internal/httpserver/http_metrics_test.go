package httpserver

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/metrics"
)

func scrapeMetrics(t *testing.T, handler http.Handler) string {
	t.Helper()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("scrape status = %d, want 200", rec.Code)
	}
	return rec.Body.String()
}

func hasMetricSeries(body, family string, labels ...string) bool {
	for _, line := range strings.Split(body, "\n") {
		if !strings.HasPrefix(line, family+"{") {
			continue
		}
		matched := true
		for _, label := range labels {
			if !strings.Contains(line, label) {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func TestHTTPMetricsActiveRequestsAndHistogramCount(t *testing.T) {
	metricsHandler, shutdown, err := metrics.New(metrics.Config{ServiceName: "inari-server", ServiceVersion: "test", ServiceInstanceID: "active", DeploymentEnvironment: "ci"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = shutdown(context.Background()) }()
	router, _ := NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, stubReady{})
	entered := make(chan struct{})
	release := make(chan struct{})
	router.Get("/api/v1/tenants/{org}", func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		w.WriteHeader(http.StatusNoContent)
	})
	requestDone := make(chan struct{})
	go func() {
		defer close(requestDone)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/tenants/acme", nil))
		if rec.Code != http.StatusNoContent {
			t.Errorf("request status = %d, want 204", rec.Code)
		}
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("request did not enter handler")
	}
	body := scrapeMetrics(t, metricsHandler)
	for _, want := range []string{"http_server_active_requests", `http_request_method="GET"`, `http_route="/api/v1/tenants/{org}"`, "} 1\n"} {
		if !strings.Contains(body, want) {
			t.Errorf("in-flight scrape missing %q\n%s", want, body)
		}
	}
	close(release)
	select {
	case <-requestDone:
	case <-time.After(time.Second):
		t.Fatal("request did not complete")
	}
	body = scrapeMetrics(t, metricsHandler)
	for _, want := range []string{"http_server_active_requests", "} 0\n", "http_server_request_duration_seconds_count", "http_server_request_duration_seconds_bucket", `le="0.005"`, `result="success"`} {
		if !strings.Contains(body, want) {
			t.Errorf("completed scrape missing %q\n%s", want, body)
		}
	}
	if strings.Contains(body, "http_server_requests_total") {
		t.Fatal("request totals must come from the duration histogram count")
	}
	firstCount := strings.Count(body, "http_server_request_duration_seconds_count")
	if again := scrapeMetrics(t, metricsHandler); strings.Count(again, "http_server_request_duration_seconds_count") != firstCount {
		t.Fatal("repeated scrape changed request count series")
	}
}

func TestHTTPMetricsNormalizesMethodsStatusesAndPaths(t *testing.T) {
	metricsHandler, shutdown, err := metrics.New(metrics.Config{ServiceName: "inari-server", ServiceVersion: "test", ServiceInstanceID: "normalize", DeploymentEnvironment: "ci"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = shutdown(context.Background()) }()
	router, _ := NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, stubReady{})
	router.Get("/api/v1/tenants/{org}", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	router.Get("/api/v1/error/{org}", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	for _, tc := range []struct {
		method, path string
		wantStatus   int
	}{
		{method: "TRACE", path: "/api/v1/tenants/acme", wantStatus: http.StatusMethodNotAllowed},
		{method: "GET", path: "/raw/org/acme?token=secret", wantStatus: http.StatusNotFound},
		{method: "GET", path: "/api/v1/error/acme", wantStatus: http.StatusInternalServerError},
	} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != tc.wantStatus {
			t.Errorf("%s %s status = %d, want %d", tc.method, tc.path, rec.Code, tc.wantStatus)
		}
	}
	body := scrapeMetrics(t, metricsHandler)
	for _, want := range []string{
		"http_server_request_duration_seconds_count",
		`http_request_method="_OTHER"`,
		`result="quality"`,
		`result="error"`,
		`error_type="internal"`,
		`http_route="other"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("normalized scrape missing %q\n%s", want, body)
		}
	}
	if !hasMetricSeries(body, "http_server_active_requests", `http_request_method="_OTHER"`) {
		t.Error("nonstandard method was dropped from active requests")
	}
	if !hasMetricSeries(body, "http_server_request_duration_seconds_count", `http_request_method="_OTHER"`, `result="quality"`) {
		t.Error("405/_OTHER was dropped from valid quality request counts")
	}
	if !hasMetricSeries(body, "http_server_request_duration_seconds_count", `result="error"`, `error_type="internal"`) {
		t.Error("server 5xx was not recorded as an internal error")
	}
	for _, forbidden := range []string{
		`http_response_status_code="405"`,
		`http_request_method="TRACE"`,
		"http_request_method_original",
		"/raw/org/acme",
		"secret",
		"acme",
	} {
		if strings.Contains(body, forbidden) {
			t.Errorf("normalized scrape contains forbidden/raw value %q\n%s", forbidden, body)
		}
	}
}

func TestHTTPMetricsClientCancellationCompletesBothInstrumentsQA(t *testing.T) {
	metricsHandler, shutdown, err := metrics.New(metrics.Config{ServiceName: "inari-server", ServiceVersion: "test", ServiceInstanceID: "canceled", DeploymentEnvironment: "ci"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = shutdown(context.Background()) }()
	router, _ := NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, stubReady{})
	ctx, cancel := context.WithCancel(context.Background())
	router.Get("/api/v1/tenants/{org}", func(w http.ResponseWriter, _ *http.Request) {
		cancel()
		w.WriteHeader(http.StatusNoContent)
	})
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/tenants/acme", nil).WithContext(ctx))

	body := scrapeMetrics(t, metricsHandler)
	if !hasMetricSeries(body, "http_server_request_duration_seconds_count", `http_request_method="GET"`, `http_route="/api/v1/tenants/{org}"`, `result="client_canceled"`, `error_type="canceled"`) {
		t.Errorf("canceled request did not record exactly the bounded cancellation outcome\n%s", body)
	}
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "http_server_active_requests{") && !strings.HasSuffix(line, "} 0") {
			t.Errorf("active request remained after cancellation: %s", line)
		}
	}
}

func TestHTTPMetricsPanicAndSaturation(t *testing.T) {
	metricsHandler, shutdown, err := metrics.New(metrics.Config{ServiceName: "inari-server", ServiceVersion: "test", ServiceInstanceID: "panic", DeploymentEnvironment: "ci"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = shutdown(context.Background()) }()
	router, _ := NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, stubReady{})
	router.Get("/api/v1/platform/feature-flags/{key}", func(http.ResponseWriter, *http.Request) {
		panic("boom")
	})
	router.Get("/api/v1/platform/feature-flags", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	})
	for _, path := range []string{"/api/v1/platform/feature-flags/acme", "/api/v1/platform/feature-flags"} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	}
	body := scrapeMetrics(t, metricsHandler)
	if !hasMetricSeries(body, "http_server_request_duration_seconds_count", `result="error"`, `error_type="internal"`) {
		t.Error("recovered panic was not recorded as an internal error")
	}
	if !hasMetricSeries(body, "http_server_request_duration_seconds_count", `result="saturation"`, `http_response_status_code="429"`) {
		t.Error("429 was not recorded as saturation")
	}
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "http_server_active_requests{") && !strings.HasSuffix(line, "} 0") {
			t.Errorf("active request remained after panic/saturation: %s", line)
		}
	}
}

func TestApplicationRouterHasNoMetricsRoute(t *testing.T) {
	router, _ := NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, stubReady{})
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("application /metrics status = %d, want 404", rec.Code)
	}
}
