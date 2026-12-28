package kubeproxy

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	tunnelv2 "github.com/7K-Inari/inari-api/gen/go/inari/tunnel/v2"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	io_prometheus_client "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/7K-Inari/inari-server/internal/authn"
	controlmetrics "github.com/7K-Inari/inari-server/internal/metrics"
)

const testKubeproxyProxyRoute = "/api/v1/tenants/{org}/clusters/{id}/proxy"

func newKubeproxyTelemetry(t *testing.T) (http.Handler, *Metrics, *SessionRegistry) {
	t.Helper()
	handler, shutdown, err := controlmetrics.New(controlmetrics.Config{
		ServiceName:           "inari-kubeproxy",
		ServiceVersion:        "4.2.0-test",
		ServiceInstanceID:     "pod-uid-123",
		DeploymentEnvironment: "ci",
		RuntimeMetricsEnabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	sessions := NewSessionRegistry()
	telemetry, err := NewMetrics(sessions)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = telemetry.Close()
		_ = shutdown(context.Background())
	})
	return handler, telemetry, sessions
}

func scrapeKubeproxyFamilies(t *testing.T, handler http.Handler) map[string]*io_prometheus_client.MetricFamily {
	t.Helper()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET /metrics status = %d, want 200", recorder.Code)
	}
	parser := expfmt.NewTextParser(model.LegacyValidation)
	families, err := parser.TextToMetricFamilies(strings.NewReader(recorder.Body.String()))
	if err != nil {
		t.Fatalf("parse scrape: %v", err)
	}
	return families
}

func kubeproxyGauge(t *testing.T, families map[string]*io_prometheus_client.MetricFamily, name string) float64 {
	t.Helper()
	family := families[name]
	if family == nil {
		t.Fatalf("gauge family %s is missing", name)
	}
	if family.GetType() != io_prometheus_client.MetricType_GAUGE || len(family.Metric) != 1 {
		t.Fatalf("%s = %+v, want one gauge sample", name, family)
	}
	return family.Metric[0].GetGauge().GetValue()
}

func assertKubeproxyHistogram(t *testing.T, family *io_prometheus_client.MetricFamily, want []float64) {
	t.Helper()
	if family == nil || family.GetType() != io_prometheus_client.MetricType_HISTOGRAM || len(family.Metric) == 0 {
		t.Fatalf("histogram = %+v, want populated HISTOGRAM", family)
	}
	for _, metric := range family.Metric {
		histogram := metric.GetHistogram()
		if len(histogram.Bucket) != len(want)+1 || !math.IsInf(histogram.Bucket[len(histogram.Bucket)-1].GetUpperBound(), 1) {
			t.Fatalf("%s buckets = %+v, want finite buckets plus +Inf", family.GetName(), histogram.Bucket)
		}
		for i, boundary := range want {
			if got := histogram.Bucket[i].GetUpperBound(); got != boundary {
				t.Errorf("%s bucket %d = %v, want %v", family.GetName(), i, got, boundary)
			}
		}
	}
}

func TestCanonicalMetricContract(t *testing.T) {
	handler, telemetry, _ := newKubeproxyTelemetry(t)
	observer, ok := any(telemetry).(interface {
		observeRequest(context.Context, string, string, string, string, time.Duration)
		observeOpen(context.Context, string, string, time.Duration)
		recordConnectionEvent(context.Context, string, string, string)
		recordRelayedBytes(context.Context, string, int)
		recordSessionEvent(context.Context, string, string)
		recordHeartbeatFailure(context.Context, string)
	})
	if !ok {
		t.Fatal("kubeproxy telemetry lacks the canonical observation contract")
	}
	ctx := context.Background()
	observer.observeRequest(ctx, "PROPFIND", testKubeproxyProxyRoute, "success", "none", 5*time.Millisecond)
	observer.observeOpen(ctx, "success", "none", 10*time.Millisecond)
	observer.recordConnectionEvent(ctx, "open", "success", "none")
	observer.recordRelayedBytes(ctx, "upstream", 128)
	observer.recordRelayedBytes(ctx, "downstream", 256)
	observer.recordSessionEvent(ctx, "register", "success")
	observer.recordHeartbeatFailure(ctx, "timeout")

	families := scrapeKubeproxyFamilies(t, handler)
	assertKubeproxyHistogram(t, families["inari_kubeproxy_request_duration_seconds"],
		[]float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10})
	assertKubeproxyHistogram(t, families["inari_kubeproxy_connection_open_duration_seconds"],
		[]float64{0.01, 0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30})
	for name, wantType := range map[string]io_prometheus_client.MetricType{
		"inari_kubeproxy_connection_events_total":         io_prometheus_client.MetricType_COUNTER,
		"inari_kubeproxy_relayed_bytes_total":             io_prometheus_client.MetricType_COUNTER,
		"inari_kubeproxy_tunnel_session_events_total":     io_prometheus_client.MetricType_COUNTER,
		"inari_kubeproxy_tunnel_heartbeat_failures_total": io_prometheus_client.MetricType_COUNTER,
		"inari_kubeproxy_connections_active":              io_prometheus_client.MetricType_GAUGE,
		"inari_kubeproxy_tunnel_sessions_active":          io_prometheus_client.MetricType_GAUGE,
	} {
		family := families[name]
		if family == nil || family.GetType() != wantType {
			t.Errorf("%s family = %+v, want %s", name, family, wantType)
		}
	}
	bodyRecorder := httptest.NewRecorder()
	handler.ServeHTTP(bodyRecorder, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := bodyRecorder.Body.String()
	for _, want := range []string{
		`http_request_method="_OTHER"`, fmt.Sprintf("http_route=%q", testKubeproxyProxyRoute),
		`result="success"`, `error_type="none"`, `reason="none"`,
		`direction="upstream"`, `direction="downstream"`, `reason="timeout"`,
		`service_name="inari-kubeproxy"`, `service_version="4.2.0-test"`,
		`service_instance_id="pod-uid-123"`, `deployment_environment_name="ci"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("canonical scrape missing %q", want)
		}
	}
	for _, forbidden := range []string{
		"inari_kubeproxy_connections_total", "inari_kubeproxy_tunnel_sessions{",
		"PROPFIND\"", "raw-cluster", "cluster_id=", "session_id=", "org_id=",
	} {
		if strings.Contains(body, forbidden) {
			t.Errorf("canonical scrape leaked legacy/unbounded value %q", forbidden)
		}
	}
}

func TestActiveGaugeCanonicalOTelUnits(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	telemetry, err := newMetrics(provider.Meter("unit-test"), NewSessionRegistry())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = telemetry.Close()
		_ = provider.Shutdown(context.Background())
	})
	var resource metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &resource); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"inari.kubeproxy.connections.active":     false,
		"inari.kubeproxy.tunnel.sessions.active": false,
	}
	for _, scope := range resource.ScopeMetrics {
		for _, metric := range scope.Metrics {
			if _, ok := want[metric.Name]; !ok {
				continue
			}
			want[metric.Name] = true
			if metric.Unit != "1" {
				t.Errorf("%s unit = %q, want %q", metric.Name, metric.Unit, "1")
			}
		}
	}
	for name, found := range want {
		if !found {
			t.Errorf("active gauge %s was not collected", name)
		}
	}
}

func TestRequestMiddlewareMeasuresEveryRequestWithoutPublicMetrics(t *testing.T) {
	handler, telemetry, sessions := newKubeproxyTelemetry(t)
	proxy := NewProxyHandler(ProxyConfig{
		Flags: StaticFlagEvaluator{Enabled: true}, Sessions: sessions,
	})
	router, err := NewServer(ServerConfig{
		Proxy: proxy, Flags: StaticFlagEvaluator{Enabled: true}, Sessions: sessions,
		AgentAuth: stubValidator{}, Metrics: telemetry,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path string
		wantStatus   int
	}{
		{method: http.MethodGet, path: "/healthz", wantStatus: http.StatusOK},
		{method: "PROPFIND", path: "/api/v1/tenants/acme/clusters/c1/proxy/api/v1/namespaces?raw=secret", wantStatus: http.StatusMethodNotAllowed},
		{method: http.MethodGet, path: "/metrics", wantStatus: http.StatusNotFound},
	} {
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(tc.method, tc.path, nil))
		if recorder.Code != tc.wantStatus {
			t.Errorf("%s %s status = %d, want %d", tc.method, tc.path, recorder.Code, tc.wantStatus)
		}
		if tc.path == "/metrics" && strings.Contains(recorder.Body.String(), "inari_kubeproxy_request_duration") {
			t.Error("public application /metrics exposed Prometheus content")
		}
	}

	families := scrapeKubeproxyFamilies(t, handler)
	family := families["inari_kubeproxy_request_duration_seconds"]
	if family == nil {
		t.Fatal("application requests produced no request.duration family")
	}
	var observations uint64
	for _, metric := range family.Metric {
		observations += metric.GetHistogram().GetSampleCount()
	}
	if observations != 3 {
		t.Errorf("request observations = %d, want 3", observations)
	}
	bodyRecorder := httptest.NewRecorder()
	handler.ServeHTTP(bodyRecorder, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := bodyRecorder.Body.String()
	for _, want := range []string{
		`http_request_method="GET"`, `http_request_method="_OTHER"`,
		`http_route="other"`, `http_route="/api/v1/tenants/{org}/clusters/{id}/proxy"`,
		`result="success"`, `result="error"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("request middleware scrape missing %q", want)
		}
	}
	for _, forbidden := range []string{"PROPFIND\"", "/api/v1/namespaces", "raw=secret", "acme/clusters", "inari_kubeproxy_connections_total"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("request middleware leaked %q", forbidden)
		}
	}
}

type failingHeartbeatQuerier struct{ err error }

func (q failingHeartbeatQuerier) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, q.err
}
func (q failingHeartbeatQuerier) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, q.err
}
func (q failingHeartbeatQuerier) QueryRow(context.Context, string, ...any) pgx.Row {
	return nil
}

func TestHeartbeatWriterRecordsBoundedFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		reason string
		call   func(context.Context, *HeartbeatWriter) error
	}{
		{name: "connect timeout", err: context.DeadlineExceeded, reason: "timeout", call: func(ctx context.Context, w *HeartbeatWriter) error {
			return w.Connected(ctx, "raw-cluster")
		}},
		{name: "seen session closed", err: context.Canceled, reason: "session_closed", call: func(ctx context.Context, w *HeartbeatWriter) error {
			return w.Seen(ctx, "raw-cluster")
		}},
		{name: "disconnect write failure", err: errors.New("private database failure"), reason: "write_failed", call: func(ctx context.Context, w *HeartbeatWriter) error {
			return w.Disconnected(ctx, "raw-cluster")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler, telemetry, _ := newKubeproxyTelemetry(t)
			writer := NewHeartbeatWriter(failingHeartbeatQuerier{err: tc.err}, "raw-instance", telemetry)
			if err := tc.call(context.Background(), writer); !errors.Is(err, tc.err) {
				t.Fatalf("heartbeat error = %v, want %v", err, tc.err)
			}
			families := scrapeKubeproxyFamilies(t, handler)
			family := families["inari_kubeproxy_tunnel_heartbeat_failures_total"]
			if family == nil {
				t.Fatal("heartbeat write failure produced no counter")
			}
			found := false
			for _, metric := range family.Metric {
				for _, label := range metric.Label {
					if label.GetName() == "reason" && label.GetValue() == tc.reason && metric.GetCounter().GetValue() == 1 {
						found = true
					}
				}
			}
			if !found {
				t.Errorf("heartbeat counter lacks reason=%q with value 1: %+v", tc.reason, family.Metric)
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/metrics", nil))
			for _, forbidden := range []string{"raw-cluster", "raw-instance", "private database failure"} {
				if strings.Contains(recorder.Body.String(), forbidden) {
					t.Errorf("heartbeat scrape leaked %q", forbidden)
				}
			}
		})
	}
}

type allowAllChecker struct{}

func (allowAllChecker) Check(context.Context, string, string, string) (bool, error) {
	return true, nil
}

func kubeproxyCounter(t *testing.T, family *io_prometheus_client.MetricFamily, labels map[string]string) float64 {
	t.Helper()
	if family == nil {
		t.Fatal("counter family is missing")
	}
	for _, metric := range family.Metric {
		matched := true
		for name, want := range labels {
			found := false
			for _, label := range metric.Label {
				if label.GetName() == name && label.GetValue() == want {
					found = true
					break
				}
			}
			if !found {
				matched = false
				break
			}
		}
		if matched {
			return metric.GetCounter().GetValue()
		}
	}
	t.Fatalf("counter with labels %v is missing: %+v", labels, family.Metric)
	return 0
}

func kubeproxyHistogramCount(t *testing.T, family *io_prometheus_client.MetricFamily, labels map[string]string) uint64 {
	t.Helper()
	if family == nil {
		t.Fatal("histogram family is missing")
	}
	for _, metric := range family.Metric {
		matched := true
		for name, want := range labels {
			found := false
			for _, label := range metric.Label {
				if label.GetName() == name && label.GetValue() == want {
					found = true
					break
				}
			}
			if !found {
				matched = false
				break
			}
		}
		if matched {
			return metric.GetHistogram().GetSampleCount()
		}
	}
	t.Fatalf("histogram with labels %v is missing: %+v", labels, family.Metric)
	return 0
}

func TestProxyObservesOpenEventsAndSuccessfulBytes(t *testing.T) {
	handler, telemetry, sessions := newKubeproxyTelemetry(t)
	var session *Session
	session = newSession(context.Background(), "c1", func(msg *tunnelv2.TunnelMessage) error {
		switch {
		case msg.GetOpen() != nil:
			session.mux.route(&tunnelv2.TunnelMessage{ConnectionId: msg.GetConnectionId(), Payload: &tunnelv2.TunnelMessage_OpenResult{
				OpenResult: &tunnelv2.TunnelOpenResult{Status: http.StatusOK},
			}})
		case msg.GetFrame() != nil && msg.GetFrame().GetHalfClose():
			session.mux.route(&tunnelv2.TunnelMessage{ConnectionId: msg.GetConnectionId(), Payload: &tunnelv2.TunnelMessage_Frame{
				Frame: &tunnelv2.TunnelFrame{Data: []byte("response")},
			}})
			session.mux.route(&tunnelv2.TunnelMessage{ConnectionId: msg.GetConnectionId(), Payload: &tunnelv2.TunnelMessage_Close{
				Close: &tunnelv2.TunnelClose{Reason: "done"},
			}})
		}
		return nil
	}, 0)
	sessions.Register(session)
	proxy := NewProxyHandler(ProxyConfig{
		Flags: StaticFlagEvaluator{Enabled: true},
		Validator: stubValidator{id: &authn.Identity{
			Subject: "user-1", Email: "user@example.test", Organizations: []string{"acme"},
		}},
		Authz: allowAllChecker{}, Sessions: sessions, Metrics: telemetry,
		OpenTimeout: 50 * time.Millisecond, MaxLifetime: time.Second,
	})
	proxy.orgIDs.Store("acme", "org-acme")
	request := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/acme/clusters/c1/proxy/api/v1/namespaces", strings.NewReader("request-bytes"))
	request.SetPathValue("org", "acme")
	request.SetPathValue("id", "c1")
	request.Header.Set("Authorization", "Bearer good")
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || recorder.Body.String() != "response" {
		t.Fatalf("proxy response = %d %q, want 200 response", recorder.Code, recorder.Body.String())
	}

	families := scrapeKubeproxyFamilies(t, handler)
	if got := kubeproxyHistogramCount(t, families["inari_kubeproxy_connection_open_duration_seconds"], map[string]string{"result": "success", "reason": "none"}); got != 1 {
		t.Errorf("successful open observations = %d, want 1", got)
	}
	if got := kubeproxyCounter(t, families["inari_kubeproxy_connection_events_total"], map[string]string{"event": "open", "result": "success", "reason": "none"}); got != 1 {
		t.Errorf("open events = %v, want 1", got)
	}
	if got := kubeproxyCounter(t, families["inari_kubeproxy_connection_events_total"], map[string]string{"event": "close", "result": "success", "reason": "none"}); got != 1 {
		t.Errorf("close events = %v, want 1", got)
	}
	if got := kubeproxyCounter(t, families["inari_kubeproxy_relayed_bytes_total"], map[string]string{"direction": "upstream"}); got != float64(len("request-bytes")) {
		t.Errorf("upstream bytes = %v, want %d", got, len("request-bytes"))
	}
	if got := kubeproxyCounter(t, families["inari_kubeproxy_relayed_bytes_total"], map[string]string{"direction": "downstream"}); got != float64(len("response")) {
		t.Errorf("downstream bytes = %v, want %d", got, len("response"))
	}
	if got := kubeproxyGauge(t, families, "inari_kubeproxy_connections_active"); got != 0 {
		t.Errorf("active connections after cleanup = %v, want 0", got)
	}
}

func TestProxyOpenFailureAndNoTunnelUseBoundedOutcomes(t *testing.T) {
	t.Run("open send failure", func(t *testing.T) {
		handler, telemetry, sessions := newKubeproxyTelemetry(t)
		session := newSession(context.Background(), "c1", func(*tunnelv2.TunnelMessage) error {
			return errors.New("private send failure")
		}, 0)
		sessions.Register(session)
		proxy := NewProxyHandler(ProxyConfig{
			Flags: StaticFlagEvaluator{Enabled: true},
			Validator: stubValidator{id: &authn.Identity{
				Subject: "user-1", Organizations: []string{"acme"},
			}},
			Authz: allowAllChecker{}, Sessions: sessions, Metrics: telemetry,
			OpenTimeout: 50 * time.Millisecond, MaxLifetime: time.Second,
		})
		proxy.orgIDs.Store("acme", "org-acme")
		request := httptest.NewRequest(http.MethodGet, "/proxy", nil)
		request.SetPathValue("org", "acme")
		request.SetPathValue("id", "c1")
		request.Header.Set("Authorization", "Bearer good")
		recorder := httptest.NewRecorder()
		proxy.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusServiceUnavailable {
			t.Fatalf("open failure status = %d, want 503", recorder.Code)
		}
		families := scrapeKubeproxyFamilies(t, handler)
		if got := kubeproxyHistogramCount(t, families["inari_kubeproxy_connection_open_duration_seconds"], map[string]string{"result": "error", "reason": "send_error"}); got != 1 {
			t.Errorf("failed open observations = %d, want 1", got)
		}
		for _, event := range []string{"open", "close"} {
			if got := kubeproxyCounter(t, families["inari_kubeproxy_connection_events_total"], map[string]string{"event": event, "result": "error", "reason": "send_error"}); got != 1 {
				t.Errorf("%s failure events = %v, want 1", event, got)
			}
		}
		if family := families["inari_kubeproxy_relayed_bytes_total"]; family != nil {
			t.Errorf("failed open emitted relayed bytes: %+v", family.Metric)
		}
	})

	t.Run("no tunnel", func(t *testing.T) {
		handler, telemetry, sessions := newKubeproxyTelemetry(t)
		proxy := NewProxyHandler(ProxyConfig{
			Flags: StaticFlagEvaluator{Enabled: true},
			Validator: stubValidator{id: &authn.Identity{
				Subject: "user-1", Organizations: []string{"acme"},
			}},
			Authz: allowAllChecker{}, Sessions: sessions, Metrics: telemetry,
		})
		proxy.orgIDs.Store("acme", "org-acme")
		request := httptest.NewRequest(http.MethodGet, "/proxy", nil)
		request.SetPathValue("org", "acme")
		request.SetPathValue("id", "c1")
		request.Header.Set("Authorization", "Bearer good")
		recorder := httptest.NewRecorder()
		proxy.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusServiceUnavailable {
			t.Fatalf("no-tunnel status = %d, want 503", recorder.Code)
		}
		families := scrapeKubeproxyFamilies(t, handler)
		if got := kubeproxyCounter(t, families["inari_kubeproxy_connection_events_total"], map[string]string{"event": "no_tunnel", "result": "error", "reason": "no_tunnel"}); got != 1 {
			t.Errorf("no-tunnel events = %v, want 1", got)
		}
		if family := families["inari_kubeproxy_connection_open_duration_seconds"]; family != nil {
			t.Errorf("no-tunnel request fabricated an open latency: %+v", family.Metric)
		}
	})
}

func TestProxyMaxLifetimeRequestOutcomeIsError(t *testing.T) {
	handler, telemetry, sessions := newKubeproxyTelemetry(t)
	var session *Session
	session = newSession(context.Background(), "c1", func(msg *tunnelv2.TunnelMessage) error {
		if msg.GetOpen() != nil {
			session.mux.route(&tunnelv2.TunnelMessage{
				ConnectionId: msg.GetConnectionId(),
				Payload: &tunnelv2.TunnelMessage_OpenResult{OpenResult: &tunnelv2.TunnelOpenResult{
					Status: http.StatusOK,
				}},
			})
		}
		return nil
	}, 0)
	sessions.Register(session)
	proxy := NewProxyHandler(ProxyConfig{
		Flags: StaticFlagEvaluator{Enabled: true},
		Validator: stubValidator{id: &authn.Identity{
			Subject: "user-1", Organizations: []string{"acme"},
		}},
		Authz: allowAllChecker{}, Sessions: sessions, Metrics: telemetry,
		OpenTimeout: time.Second, MaxLifetime: 25 * time.Millisecond,
	})
	proxy.orgIDs.Store("acme", "org-acme")
	router, err := NewServer(ServerConfig{
		Proxy: proxy, Flags: StaticFlagEvaluator{Enabled: true}, Sessions: sessions,
		AgentAuth: stubValidator{}, Metrics: telemetry,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet,
		"/api/v1/tenants/acme/clusters/c1/proxy/api/v1/namespaces", nil)
	request.Header.Set("Authorization", "Bearer good")
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want a committed 200 before max-lifetime expiry", recorder.Code)
	}

	families := scrapeKubeproxyFamilies(t, handler)
	requests := families["inari_kubeproxy_request_duration_seconds"]
	if got := kubeproxyHistogramCount(t, requests, map[string]string{
		"result": "error", "error_type": "deadline_exceeded",
	}); got != 1 {
		t.Errorf("max-lifetime request error observations = %d, want 1", got)
	}
	for _, metric := range requests.Metric {
		for _, label := range metric.Label {
			if label.GetName() == "result" && label.GetValue() == "success" {
				t.Errorf("max-lifetime reset produced a successful request sample: %+v", metric)
			}
		}
	}
	if got := kubeproxyCounter(t, families["inari_kubeproxy_connection_events_total"], map[string]string{
		"event": "close", "result": "error", "reason": "max_lifetime",
	}); got != 1 {
		t.Errorf("max-lifetime close events = %v, want 1", got)
	}
}

func TestCurrentStateUsesLiveRegistriesNotLifecycleEvents(t *testing.T) {
	handler, _, sessions := newKubeproxyTelemetry(t)
	ctx := context.Background()
	first := newSession(ctx, "c1", func(*tunnelv2.TunnelMessage) error { return nil }, 0)
	sessions.Register(first)
	if got := kubeproxyGauge(t, scrapeKubeproxyFamilies(t, handler), "inari_kubeproxy_tunnel_sessions_active"); got != 1 {
		t.Fatalf("active sessions after register = %v, want 1", got)
	}
	_ = first.mux.alloc("conn-1")
	if got := kubeproxyGauge(t, scrapeKubeproxyFamilies(t, handler), "inari_kubeproxy_connections_active"); got != 1 {
		t.Fatalf("active connections after alloc = %v, want 1", got)
	}

	second := newSession(ctx, "c1", func(*tunnelv2.TunnelMessage) error { return nil }, 0)
	sessions.Register(second)
	sessions.Unregister(first) // stale cleanup must not clobber the replacement.
	if got := kubeproxyGauge(t, scrapeKubeproxyFamilies(t, handler), "inari_kubeproxy_tunnel_sessions_active"); got != 1 {
		t.Fatalf("active sessions after replacement/stale unregister = %v, want 1", got)
	}
	first.mux.remove("conn-1")
	first.mux.remove("conn-1") // duplicate cleanup cannot make the gauge negative.
	if got := kubeproxyGauge(t, scrapeKubeproxyFamilies(t, handler), "inari_kubeproxy_connections_active"); got != 0 {
		t.Fatalf("active connections after idempotent removal = %v, want 0", got)
	}
	sessions.Unregister(second)
	if got := kubeproxyGauge(t, scrapeKubeproxyFamilies(t, handler), "inari_kubeproxy_tunnel_sessions_active"); got != 0 {
		t.Fatalf("active sessions after unregister = %v, want 0", got)
	}
}

func metricTimeSeries(family *io_prometheus_client.MetricFamily) int {
	series := 0
	for _, metric := range family.Metric {
		switch family.GetType() {
		case io_prometheus_client.MetricType_HISTOGRAM:
			series += len(metric.GetHistogram().Bucket) + 2 // buckets including +Inf, plus sum/count
		case io_prometheus_client.MetricType_SUMMARY:
			series += len(metric.GetSummary().Quantile) + 2
		default:
			series++
		}
	}
	return series
}

func TestKubeproxyRuntimeAndActualSeriesBudget(t *testing.T) {
	handler, telemetry, _ := newKubeproxyTelemetry(t)
	observer := any(telemetry).(interface {
		observeRequest(context.Context, string, string, string, string, time.Duration)
		observeOpen(context.Context, string, string, time.Duration)
		recordConnectionEvent(context.Context, string, string, string)
		recordRelayedBytes(context.Context, string, int)
		recordSessionEvent(context.Context, string, string)
		recordHeartbeatFailure(context.Context, string)
	})
	ctx := context.Background()
	methods := []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions, http.MethodHead, "PROPFIND"}
	routes := []string{kubeproxyProxyRoute, kubeproxyTunnelRoute, "/raw/private/path"}
	outcomes := []struct{ result, errorType string }{
		{"success", "none"}, {"error", "none"}, {"error", "internal"},
		{"error", "deadline_exceeded"}, {"error", "unavailable"}, {"error", "timeout"},
		{"error", "canceled"}, {"error", "other"},
	}
	for _, method := range methods {
		for _, route := range routes {
			for _, outcome := range outcomes {
				observer.observeRequest(ctx, method, route, outcome.result, outcome.errorType, time.Millisecond)
			}
		}
	}
	observer.observeOpen(ctx, "success", "none", time.Millisecond)
	for _, reason := range []string{"byte_cap_exceeded", "no_tunnel", "max_lifetime", "shutdown", "recv_error", "send_error", "other"} {
		observer.observeOpen(ctx, "error", reason, time.Millisecond)
	}
	for _, event := range []string{"open", "close", "byte_cap_exceeded", "no_tunnel"} {
		for _, result := range []string{"success", "error"} {
			for _, reason := range []string{"none", "byte_cap_exceeded", "no_tunnel", "max_lifetime", "shutdown", "recv_error", "send_error", "other"} {
				observer.recordConnectionEvent(ctx, event, result, reason)
			}
		}
	}
	observer.recordRelayedBytes(ctx, "upstream", 1)
	observer.recordRelayedBytes(ctx, "downstream", 1)
	for _, event := range []string{"register", "unregister"} {
		for _, result := range []string{"success", "error"} {
			observer.recordSessionEvent(ctx, event, result)
		}
	}
	for _, reason := range []string{"timeout", "write_failed", "session_closed", "other"} {
		observer.recordHeartbeatFailure(ctx, reason)
	}

	families := scrapeKubeproxyFamilies(t, handler)
	custom, runtime := 0, 0
	for name, family := range families {
		series := metricTimeSeries(family)
		switch {
		case strings.HasPrefix(name, "go_") || strings.HasPrefix(name, "process_"):
			runtime += series
		case strings.HasPrefix(name, "inari_kubeproxy_"):
			custom += series
		default:
			continue
		}
		for _, metric := range family.Metric {
			labels := map[string]string{}
			for _, label := range metric.Label {
				labels[label.GetName()] = label.GetValue()
			}
			for key, want := range map[string]string{
				"service_name": "inari-kubeproxy", "service_version": "4.2.0-test",
				"service_instance_id": "pod-uid-123", "deployment_environment_name": "ci",
			} {
				if labels[key] != want {
					t.Errorf("%s resource label %s = %q, want %q", name, key, labels[key], want)
				}
			}
		}
	}
	if runtime == 0 || runtime > 256 {
		t.Errorf("Go/process runtime series = %d, want 1..256", runtime)
	}
	if total := custom + runtime; total > 5000 {
		t.Errorf("actual kubeproxy series = custom %d + runtime %d = %d, exceeds 5000", custom, runtime, total)
	} else {
		t.Logf("actual kubeproxy series budget: custom=%d runtime=%d total=%d", custom, runtime, total)
	}
	for _, name := range []string{"go_goroutines", "process_cpu_seconds_total"} {
		if families[name] == nil {
			t.Errorf("standard runtime family %s is missing", name)
		}
	}
	for name := range families {
		if strings.HasPrefix(name, "inari_kubeproxy_") && strings.HasSuffix(name, "_ratio") {
			t.Errorf("canonical gauge was emitted with a ratio suffix: %s", name)
		}
	}
}

func TestByteCapEventIsOnceAndDoesNotCountRelayedBytes(t *testing.T) {
	handler, telemetry, _ := newKubeproxyTelemetry(t)
	mux := newConnMux("c1", 150)
	mux.telemetry = telemetry
	mux.alloc("conn-1")
	mux.route(frameMsg("conn-1", 100))
	mux.route(frameMsg("conn-1", 100))
	mux.route(frameMsg("conn-1", 100))
	families := scrapeKubeproxyFamilies(t, handler)
	if got := kubeproxyCounter(t, families["inari_kubeproxy_connection_events_total"], map[string]string{
		"event": "byte_cap_exceeded", "result": "error", "reason": "byte_cap_exceeded",
	}); got != 1 {
		t.Errorf("byte-cap events = %v, want exactly 1", got)
	}
	if family := families["inari_kubeproxy_relayed_bytes_total"]; family != nil {
		t.Errorf("unwritten cap-limited frames counted as relayed bytes: %+v", family.Metric)
	}
}

type partialResultWriter struct {
	n   int
	err error
}

func (w partialResultWriter) Write(p []byte) (int, error) {
	return min(w.n, len(p)), w.err
}

func TestDownstreamBytesUseActualSuccessfulWriteCount(t *testing.T) {
	handler, telemetry, _ := newKubeproxyTelemetry(t)
	writeErr := errors.New("client disconnected")
	n, err := writeDownstream(partialResultWriter{n: 3, err: writeErr}, []byte("abcdef"), telemetry)
	if n != 3 || !errors.Is(err, writeErr) {
		t.Fatalf("partial write = %d, %v; want 3, %v", n, err, writeErr)
	}
	if _, err := writeDownstream(partialResultWriter{n: 0, err: writeErr}, []byte("ignored"), telemetry); !errors.Is(err, writeErr) {
		t.Fatalf("failed write error = %v, want %v", err, writeErr)
	}
	families := scrapeKubeproxyFamilies(t, handler)
	if got := kubeproxyCounter(t, families["inari_kubeproxy_relayed_bytes_total"], map[string]string{"direction": "downstream"}); got != 3 {
		t.Errorf("downstream bytes = %v, want only the 3 successfully written bytes", got)
	}
}

func TestCurrentStateDoesNotCarryAcrossProviderReset(t *testing.T) {
	_, _, oldSessions := newKubeproxyTelemetry(t)
	oldSession := newSession(context.Background(), "c1", func(*tunnelv2.TunnelMessage) error { return nil }, 0)
	oldSessions.Register(oldSession)
	_ = oldSession.mux.alloc("old-connection")
	if oldSessions.len() != 1 || oldSession.mux.telemetry.liveConnections.Load() != 1 {
		t.Fatal("test setup did not create live state in the old provider")
	}

	handler, _, _ := newKubeproxyTelemetry(t)
	families := scrapeKubeproxyFamilies(t, handler)
	if got := kubeproxyGauge(t, families, "inari_kubeproxy_tunnel_sessions_active"); got != 0 {
		t.Errorf("new provider inherited active sessions = %v, want 0", got)
	}
	if got := kubeproxyGauge(t, families, "inari_kubeproxy_connections_active"); got != 0 {
		t.Errorf("new provider inherited active connections = %v, want 0", got)
	}
}

func TestCurrentStateRemainsConsistentUnderConcurrency(t *testing.T) {
	handler, telemetry, sessions := newKubeproxyTelemetry(t)
	session := newSession(context.Background(), "c1", func(*tunnelv2.TunnelMessage) error { return nil }, 0)
	sessions.Register(session)
	var wg sync.WaitGroup
	for worker := 0; worker < 16; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				id := fmt.Sprintf("%d-%d", worker, i)
				session.mux.alloc(id)
				session.mux.remove(id)
				session.mux.remove(id)
			}
		}(worker)
	}
	for i := 0; i < 20; i++ {
		_ = scrapeKubeproxyFamilies(t, handler)
	}
	wg.Wait()
	families := scrapeKubeproxyFamilies(t, handler)
	if got := kubeproxyGauge(t, families, "inari_kubeproxy_connections_active"); got != 0 {
		t.Errorf("active connections after concurrent cleanup = %v, want 0", got)
	}
	if got := telemetry.liveConnections.Load(); got != 0 {
		t.Errorf("authoritative live count = %d, want 0", got)
	}
}
