package metrics

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestOTLPExporterFlushesToEphemeralReceiverOnShutdown(t *testing.T) {
	var requests atomic.Int64
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/metrics" {
			t.Errorf("OTLP path = %q, want /v1/metrics", r.URL.Path)
		}
		requests.Add(1)
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", receiver.URL)
	t.Setenv("OTEL_METRIC_EXPORT_INTERVAL", "3600000")
	_, shutdown, err := New()
	if err != nil {
		t.Fatal(err)
	}
	RecordCacheOp(context.Background(), CachePEP, "memory", OpGet, ResultHit)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := shutdown(ctx); err != nil {
		t.Fatalf("shutdown flush: %v", err)
	}
	if requests.Load() == 0 {
		t.Fatal("ephemeral OTLP receiver received no export")
	}
}

func TestOTLPExportFailureDoesNotBlockApplicationRequests(t *testing.T) {
	var requests atomic.Int64
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer receiver.Close()
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", receiver.URL)
	t.Setenv("OTEL_METRIC_EXPORT_INTERVAL", "10")
	_, shutdown, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = shutdown(ctx)
	}()

	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		RecordCacheOp(r.Context(), CachePEP, "memory", OpGet, ResultHit)
		w.WriteHeader(http.StatusNoContent)
	})
	done := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/tenants/acme", nil))
		done <- rec.Code
	}()
	select {
	case status := <-done:
		if status != http.StatusNoContent {
			t.Fatalf("application status = %d, want 204", status)
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("application request blocked on OTLP export")
	}
	deadline := time.Now().Add(2 * time.Second)
	for requests.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if requests.Load() == 0 {
		t.Fatal("failing ephemeral receiver received no export attempt")
	}
}

func TestOTLPClosedReceiverFailsOpenAndShutdownIsBoundedQA(t *testing.T) {
	receiver := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	endpoint := receiver.URL
	receiver.Close()
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint)
	t.Setenv("OTEL_METRIC_EXPORT_INTERVAL", "10")
	h, shutdown, err := New()
	if err != nil {
		t.Fatal(err)
	}

	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		RecordCacheOp(r.Context(), CachePEP, "memory", OpGet, ResultHit)
		w.WriteHeader(http.StatusNoContent)
	})
	done := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/tenants/acme", nil))
		done <- rec.Code
	}()
	select {
	case status := <-done:
		if status != http.StatusNoContent {
			t.Fatalf("application status = %d, want 204", status)
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("application request blocked on a closed OTLP receiver")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("Prometheus status with closed OTLP receiver = %d, want 200", rec.Code)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	started := time.Now()
	_ = shutdown(ctx)
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("shutdown with closed OTLP receiver took %s, want bounded completion", elapsed)
	}
}

func TestInvalidOTLPConfigurationFailsOpenWithPrometheus(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "://invalid-endpoint")
	h, shutdown, err := New()
	if err != nil {
		t.Fatalf("optional OTLP configuration blocked provider startup: %v", err)
	}
	defer func() { _ = shutdown(context.Background()) }()
	RecordCacheOp(context.Background(), CachePEP, "memory", OpGet, ResultHit)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("Prometheus status = %d, want 200", rec.Code)
	}
}
