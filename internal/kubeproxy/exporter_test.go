package kubeproxy

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	controlmetrics "github.com/7K-Inari/inari-server/internal/metrics"
)

func TestKubeproxyOTLPExportContainsCanonicalMetricAndIdentity(t *testing.T) {
	received := make(chan []byte, 1)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/metrics" {
			t.Errorf("OTLP path = %q, want /v1/metrics", r.URL.Path)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received <- body
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", receiver.URL)
	t.Setenv("OTEL_METRIC_EXPORT_INTERVAL", "3600000")

	_, shutdown, err := controlmetrics.New(controlmetrics.Config{
		ServiceName: "inari-kubeproxy", ServiceVersion: "4.2.0-test", ServiceInstanceID: "pod-uid-123",
		DeploymentEnvironment: "ci", OTLPEnabled: true, RuntimeMetricsEnabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	sessions := NewSessionRegistry()
	telemetry, err := NewMetrics(sessions)
	if err != nil {
		t.Fatal(err)
	}
	telemetry.observeRequest(context.Background(), "PROPFIND", kubeproxyProxyRoute, "success", "none", 5*time.Millisecond)
	_ = telemetry.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := shutdown(ctx); err != nil {
		t.Fatalf("shutdown flush: %v", err)
	}

	var request []byte
	select {
	case request = <-received:
	case <-time.After(2 * time.Second):
		t.Fatal("ephemeral OTLP receiver received no kubeproxy export")
	}
	for _, want := range []string{
		"inari.kubeproxy.request.duration", "service.name", "inari-kubeproxy",
		"service.version", "4.2.0-test", "service.instance.id", "pod-uid-123",
		"deployment.environment.name", "ci",
	} {
		if !bytes.Contains(request, []byte(want)) {
			t.Errorf("OTLP payload missing %q", want)
		}
	}
	for _, runtimeName := range []string{"go_goroutines", "process_cpu_seconds_total"} {
		if bytes.Contains(request, []byte(runtimeName)) {
			t.Errorf("Prometheus-only runtime family %s was exported through OTLP", runtimeName)
		}
	}
}

func TestKubeproxyOTLPErrorsFailOpenAndShutdownIsBounded(t *testing.T) {
	for _, tc := range []struct {
		name          string
		closeReceiver bool
	}{
		{name: "failing receiver"},
		{name: "closed receiver", closeReceiver: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var exports atomic.Int64
			receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				exports.Add(1)
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
			}))
			endpoint := receiver.URL
			if tc.closeReceiver {
				receiver.Close()
			} else {
				defer receiver.Close()
			}
			t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint)
			t.Setenv("OTEL_METRIC_EXPORT_INTERVAL", "10")
			handler, shutdown, err := controlmetrics.New(controlmetrics.Config{
				ServiceName: "inari-kubeproxy", ServiceVersion: "4.2.0-test", ServiceInstanceID: "pod-uid-123",
				DeploymentEnvironment: "ci", OTLPEnabled: true, RuntimeMetricsEnabled: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			sessions := NewSessionRegistry()
			telemetry, err := NewMetrics(sessions)
			if err != nil {
				t.Fatal(err)
			}
			proxy := NewProxyHandler(ProxyConfig{Flags: StaticFlagEvaluator{Enabled: true}, Sessions: sessions})
			router, err := NewServer(ServerConfig{
				Proxy: proxy, Flags: StaticFlagEvaluator{Enabled: true}, Sessions: sessions,
				AgentAuth: stubValidator{}, Metrics: telemetry,
			})
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan int, 1)
			go func() {
				recorder := httptest.NewRecorder()
				router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/healthz", nil))
				done <- recorder.Code
			}()
			select {
			case status := <-done:
				if status != http.StatusOK {
					t.Fatalf("application status = %d, want 200", status)
				}
			case <-time.After(250 * time.Millisecond):
				t.Fatal("application request blocked on OTLP export")
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/metrics", nil))
			if recorder.Code != http.StatusOK {
				t.Fatalf("Prometheus status with failing OTLP receiver = %d, want 200", recorder.Code)
			}
			_ = telemetry.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			started := time.Now()
			_ = shutdown(ctx)
			if elapsed := time.Since(started); elapsed > time.Second {
				t.Fatalf("shutdown with failing OTLP receiver took %s", elapsed)
			}
			if !tc.closeReceiver && exports.Load() == 0 {
				t.Fatal("failing ephemeral receiver received no export attempt")
			}
		})
	}
}
