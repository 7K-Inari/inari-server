package agentfleet

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestPrometheusEventRecoveryMetricSource(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		value := "0"
		if calls.Add(1) > 1 {
			value = "1"
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"status":"success","data":{"result":[{"value":[1,%q]}]}}`, value)
	}))
	defer server.Close()
	source := &PrometheusEventRecoveryMetricSource{Client: &PrometheusClient{Endpoint: server.URL}, Isolated: true}
	if err := source.StartEventRecoveryMetric(context.Background()); err != nil {
		t.Fatal(err)
	}
	delta, err := source.ClaimExpiredDelta(context.Background())
	if err != nil || delta != 1 {
		t.Fatalf("claim_expired delta = %d, err=%v", delta, err)
	}
}

func TestPrometheusEventRecoveryMetricSourceRejectsSharedSource(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	source := &PrometheusEventRecoveryMetricSource{Client: &PrometheusClient{Endpoint: server.URL}, Isolated: false}
	if err := source.StartEventRecoveryMetric(context.Background()); err == nil {
		t.Fatal("shared metric source passed")
	}
	if calls != 0 {
		t.Fatalf("shared source caused %d HTTP calls", calls)
	}
	if _, err := source.ClaimExpiredDelta(context.Background()); err == nil {
		t.Fatal("delta without baseline passed")
	}
}

func TestRecoveryMetricSourceFromEnv(t *testing.T) {
	t.Setenv("AGENTFLEET_RECOVERY_PROMETHEUS_URL", "")
	if got := newRecoveryMetricSourceFromEnv(); got != nil {
		t.Fatalf("empty metric endpoint produced %T", got)
	}
	t.Setenv("AGENTFLEET_RECOVERY_PROMETHEUS_URL", "http://metrics.local")
	t.Setenv("AGENTFLEET_RECOVERY_METRICS_ISOLATED", "true")
	got := newRecoveryMetricSourceFromEnv()
	source, ok := got.(*PrometheusEventRecoveryMetricSource)
	if !ok || !source.Isolated || source.Client.Endpoint != "http://metrics.local" {
		t.Fatalf("metric source = %#v", got)
	}
}
