package agentfleet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"

	io_prometheus_client "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

const (
	KubeproxyMeasurementOnly = "measurement_only"
	KubeproxyExecuted        = "EXECUTED"
	KubeproxyNotRun          = "NOT_RUN"
	KubeproxySeriesLimit     = 5000
	KubeproxyRuntimeReserve  = 256
)

var (
	canonicalAPIHTTPSecondsV1       = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10}
	canonicalKubeproxyOpenSecondsV1 = []float64{0.01, 0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30}
)

type canonicalKubeproxyQuery struct {
	id         string
	expression string
}

var canonicalKubeproxyQueries = []canonicalKubeproxyQuery{
	{id: "query-kubeproxy-open-p95", expression: `histogram_quantile(0.95, sum(rate(inari_kubeproxy_connection_open_duration_seconds_bucket{service_name="inari-kubeproxy"}[5m])) by (le))`},
	{id: "query-kubeproxy-active", expression: `max(inari_kubeproxy_connections_active{service_name="inari-kubeproxy"})`},
	{id: "query-kubeproxy-heartbeat-rate", expression: `sum(rate(inari_kubeproxy_tunnel_heartbeat_failures_total{service_name="inari-kubeproxy"}[5m]))`},
}

type KubeproxySeriesBudget struct {
	Custom         int `json:"custom"`
	Runtime        int `json:"runtime"`
	Total          int `json:"total"`
	RuntimeReserve int `json:"runtimeReserve"`
	Limit          int `json:"limit"`
}

type KubeproxyRecoveryEvidence struct {
	Status     string   `json:"status"`
	RTOSeconds *float64 `json:"rtoSeconds,omitempty"`
	Reason     string   `json:"reason,omitempty"`
}

type KubeproxyMetricEvidence struct {
	Status                     string                              `json:"status"`
	Evaluation                 string                              `json:"evaluation"`
	ResourceIdentity           map[string]string                   `json:"resourceIdentity"`
	Series                     KubeproxySeriesBudget               `json:"series"`
	Histograms                 map[string]ServiceHistogramEvidence `json:"histograms"`
	RequestObservations        uint64                              `json:"requestObservations"`
	RequestSuccessObservations uint64                              `json:"requestSuccessObservations"`
	OpenObservations           uint64                              `json:"openObservations"`
	OpenSuccessObservations    uint64                              `json:"openSuccessObservations"`
	ActiveConnections          float64                             `json:"activeConnections"`
	ActiveSessions             float64                             `json:"activeSessions"`
	ConnectionEvents           map[string]float64                  `json:"connectionEvents,omitempty"`
	RelayedBytes               map[string]float64                  `json:"relayedBytes,omitempty"`
	SessionEvents              map[string]float64                  `json:"sessionEvents,omitempty"`
	HeartbeatFailures          map[string]float64                  `json:"heartbeatFailures,omitempty"`
	Recovery                   *KubeproxyRecoveryEvidence          `json:"recovery,omitempty"`
}

func NewKubeproxyRecoveryEvidence(status string, disruptedAt, restoredAt *time.Time, reason string) (KubeproxyRecoveryEvidence, error) {
	evidence := KubeproxyRecoveryEvidence{Status: status, Reason: strings.TrimSpace(reason)}
	switch status {
	case KubeproxyExecuted:
		if disruptedAt == nil || restoredAt == nil || disruptedAt.IsZero() || restoredAt.IsZero() {
			return KubeproxyRecoveryEvidence{}, errors.New("agentfleet: executed kubeproxy recovery requires real disruption and restoration timestamps")
		}
		if restoredAt.Before(*disruptedAt) {
			return KubeproxyRecoveryEvidence{}, errors.New("agentfleet: kubeproxy restoration timestamp precedes disruption")
		}
		rtoSeconds := restoredAt.Sub(*disruptedAt).Seconds()
		if math.IsNaN(rtoSeconds) || math.IsInf(rtoSeconds, 0) || rtoSeconds < 0 {
			return KubeproxyRecoveryEvidence{}, errors.New("agentfleet: executed kubeproxy recovery requires a finite non-negative RTO")
		}
		evidence.RTOSeconds = &rtoSeconds
	case KubeproxyNotRun:
		if disruptedAt != nil || restoredAt != nil {
			return KubeproxyRecoveryEvidence{}, errors.New("agentfleet: NOT_RUN kubeproxy recovery cannot contain recovery timestamps or an RTO")
		}
		if evidence.Reason == "" {
			return KubeproxyRecoveryEvidence{}, errors.New("agentfleet: NOT_RUN kubeproxy recovery requires a reason")
		}
	default:
		return KubeproxyRecoveryEvidence{}, errors.New("agentfleet: invalid kubeproxy recovery status")
	}
	return evidence, nil
}

type kubeproxyFamilyContract struct {
	metricType io_prometheus_client.MetricType
	labels     map[string][]string
}

var kubeproxyFamilyContracts = map[string]kubeproxyFamilyContract{
	"inari_kubeproxy_request_duration_seconds": {
		metricType: io_prometheus_client.MetricType_HISTOGRAM,
		labels: map[string][]string{
			"http_request_method": {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "_OTHER"},
			"http_route":          {"/api/v1/tenants/{org}/clusters/{id}/proxy", "/inari.tunnel.v2.TunnelService/Connect", "other"},
			"result":              {"success", "error"},
			"error_type":          {"none", "internal", "deadline_exceeded", "unavailable", "timeout", "canceled", "other"},
		},
	},
	"inari_kubeproxy_connection_open_duration_seconds": {
		metricType: io_prometheus_client.MetricType_HISTOGRAM,
		labels: map[string][]string{
			"result": {"success", "error"},
			"reason": {"none", "byte_cap_exceeded", "no_tunnel", "max_lifetime", "shutdown", "recv_error", "send_error", "other"},
		},
	},
	"inari_kubeproxy_connections_active": {
		metricType: io_prometheus_client.MetricType_GAUGE,
	},
	"inari_kubeproxy_connection_events_total": {
		metricType: io_prometheus_client.MetricType_COUNTER,
		labels: map[string][]string{
			"event":  {"open", "close", "byte_cap_exceeded", "no_tunnel"},
			"result": {"success", "error"},
			"reason": {"none", "byte_cap_exceeded", "no_tunnel", "max_lifetime", "shutdown", "recv_error", "send_error", "other"},
		},
	},
	"inari_kubeproxy_relayed_bytes_total": {
		metricType: io_prometheus_client.MetricType_COUNTER,
		labels:     map[string][]string{"direction": {"upstream", "downstream"}},
	},
	"inari_kubeproxy_tunnel_sessions_active": {
		metricType: io_prometheus_client.MetricType_GAUGE,
	},
	"inari_kubeproxy_tunnel_session_events_total": {
		metricType: io_prometheus_client.MetricType_COUNTER,
		labels: map[string][]string{
			"event": {"register", "unregister"}, "result": {"success", "error"},
		},
	},
	"inari_kubeproxy_tunnel_heartbeat_failures_total": {
		metricType: io_prometheus_client.MetricType_COUNTER,
		labels:     map[string][]string{"reason": {"timeout", "write_failed", "session_closed", "other"}},
	},
}

var kubeproxyResourceLabels = map[string]string{
	"service_name": "inari-kubeproxy", "service_version": "",
	"service_instance_id": "", "deployment_environment_name": "",
}

func allowedKubeproxyValue(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

func kubeproxySeries(family *io_prometheus_client.MetricFamily) int {
	series := 0
	for _, metric := range family.Metric {
		switch family.GetType() {
		case io_prometheus_client.MetricType_HISTOGRAM:
			series += len(metric.GetHistogram().Bucket) + 2
		case io_prometheus_client.MetricType_SUMMARY:
			series += len(metric.GetSummary().Quantile) + 2
		default:
			series++
		}
	}
	return series
}

func scrapeKubeproxyMetricEvidence(ctx context.Context, endpoint string) (*KubeproxyMetricEvidence, error) {
	parsed, err := url.ParseRequestURI(endpoint)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, errors.New("agentfleet: kubeproxy metrics URL must be an absolute HTTP(S) URL")
	}
	if parsed.User != nil || parsed.Path != "/metrics" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("agentfleet: kubeproxy metrics URL must be exactly the private /metrics endpoint without credentials or query")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("agentfleet: scrape private kubeproxy metrics: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("agentfleet: private kubeproxy metrics scrape returned HTTP %d", resp.StatusCode)
	}
	return parseKubeproxyMetricScrape(io.LimitReader(resp.Body, 4<<20))
}

func parseKubeproxyMetricScrape(body io.Reader) (*KubeproxyMetricEvidence, error) {
	parser := expfmt.NewTextParser(model.LegacyValidation)
	families, err := parser.TextToMetricFamilies(body)
	if err != nil {
		return nil, fmt.Errorf("agentfleet: parse kubeproxy metrics: %w", err)
	}
	evidence := &KubeproxyMetricEvidence{
		Status: KubeproxyExecuted, Evaluation: KubeproxyMeasurementOnly,
		ResourceIdentity: map[string]string{}, Histograms: map[string]ServiceHistogramEvidence{},
		ConnectionEvents: map[string]float64{}, RelayedBytes: map[string]float64{},
		SessionEvents: map[string]float64{}, HeartbeatFailures: map[string]float64{},
		Series: KubeproxySeriesBudget{RuntimeReserve: KubeproxyRuntimeReserve, Limit: KubeproxySeriesLimit},
		Recovery: &KubeproxyRecoveryEvidence{
			Status: KubeproxyNotRun, Reason: "recovery disruption/restoration timestamps were not supplied",
		},
	}
	for name, family := range families {
		series := kubeproxySeries(family)
		evidence.Series.Total += series
		isRuntime := strings.HasPrefix(name, "go_") || strings.HasPrefix(name, "process_")
		if isRuntime {
			evidence.Series.Runtime += series
		}
		contract, isCustom := kubeproxyFamilyContracts[name]
		if strings.HasPrefix(name, "inari_kubeproxy_") && !isCustom {
			return nil, fmt.Errorf("agentfleet: unknown or legacy kubeproxy family %s", name)
		}
		if isCustom {
			evidence.Series.Custom += series
		}
		if !isCustom && !isRuntime {
			continue
		}
		if isCustom && family.GetType() != contract.metricType {
			return nil, fmt.Errorf("agentfleet: %s type = %s, want %s", name, family.GetType(), contract.metricType)
		}
		for _, metric := range family.Metric {
			labels := map[string]string{}
			for _, label := range metric.Label {
				labelName, value := label.GetName(), label.GetValue()
				labels[labelName] = value
				if strings.HasPrefix(labelName, "otel_scope_") {
					continue
				}
				if expected, isResource := kubeproxyResourceLabels[labelName]; isResource {
					if expected != "" && value != expected {
						return nil, fmt.Errorf("agentfleet: %s resource label %s = %q", name, labelName, value)
					}
					if value == "" {
						return nil, fmt.Errorf("agentfleet: %s resource label %s is empty", name, labelName)
					}
					if previous, exists := evidence.ResourceIdentity[labelName]; exists && previous != value {
						return nil, fmt.Errorf("agentfleet: inconsistent kubeproxy resource label %s = %q, previously %q", labelName, value, previous)
					}
					evidence.ResourceIdentity[labelName] = value
					continue
				}
				if !isCustom {
					continue
				}
				allowed, ok := contract.labels[labelName]
				if !ok || !allowedKubeproxyValue(allowed, value) {
					return nil, fmt.Errorf("agentfleet: forbidden kubeproxy label %s=%q on %s", labelName, value, name)
				}
			}
			for labelName := range kubeproxyResourceLabels {
				if labels[labelName] == "" {
					return nil, fmt.Errorf("agentfleet: %s lacks resource label %s", name, labelName)
				}
			}
			if isCustom {
				for labelName := range contract.labels {
					if _, present := labels[labelName]; !present && labelName != "error_type" {
						return nil, fmt.Errorf("agentfleet: %s lacks application label %s", name, labelName)
					}
				}
			}
		}
	}
	if evidence.Series.Runtime > KubeproxyRuntimeReserve || evidence.Series.Total > KubeproxySeriesLimit {
		return nil, fmt.Errorf("agentfleet: kubeproxy series budget exceeded: runtime=%d total=%d", evidence.Series.Runtime, evidence.Series.Total)
	}
	for _, name := range []string{"inari_kubeproxy_request_duration_seconds", "inari_kubeproxy_connection_open_duration_seconds", "inari_kubeproxy_connections_active", "inari_kubeproxy_tunnel_sessions_active"} {
		if families[name] == nil {
			return nil, fmt.Errorf("agentfleet: required kubeproxy family %s is missing", name)
		}
	}
	for _, item := range []struct {
		name    string
		buckets []float64
	}{
		{"inari_kubeproxy_request_duration_seconds", canonicalAPIHTTPSecondsV1},
		{"inari_kubeproxy_connection_open_duration_seconds", canonicalKubeproxyOpenSecondsV1},
	} {
		histogram, err := histogramEvidence(families[item.name], item.buckets)
		if err != nil {
			return nil, err
		}
		evidence.Histograms[item.name] = histogram
		for _, metric := range families[item.name].Metric {
			result := ""
			for _, label := range metric.Label {
				if label.GetName() == "result" {
					result = label.GetValue()
				}
			}
			if item.name == "inari_kubeproxy_request_duration_seconds" {
				evidence.RequestObservations += metric.GetHistogram().GetSampleCount()
				if result == "success" {
					evidence.RequestSuccessObservations += metric.GetHistogram().GetSampleCount()
				}
			} else {
				evidence.OpenObservations += metric.GetHistogram().GetSampleCount()
				if result == "success" {
					evidence.OpenSuccessObservations += metric.GetHistogram().GetSampleCount()
				}
			}
		}
	}
	for _, item := range []struct {
		name   string
		target *float64
	}{
		{"inari_kubeproxy_connections_active", &evidence.ActiveConnections},
		{"inari_kubeproxy_tunnel_sessions_active", &evidence.ActiveSessions},
	} {
		value, err := gaugeValue(families[item.name])
		if err != nil || value < 0 {
			return nil, fmt.Errorf("agentfleet: invalid kubeproxy current state %s", item.name)
		}
		*item.target = value
	}
	for _, item := range []struct {
		name string
		dst  map[string]float64
	}{
		{"inari_kubeproxy_connection_events_total", evidence.ConnectionEvents},
		{"inari_kubeproxy_relayed_bytes_total", evidence.RelayedBytes},
		{"inari_kubeproxy_tunnel_session_events_total", evidence.SessionEvents},
		{"inari_kubeproxy_tunnel_heartbeat_failures_total", evidence.HeartbeatFailures},
	} {
		family := families[item.name]
		if family == nil {
			continue
		}
		for _, metric := range family.Metric {
			value := metric.GetCounter().GetValue()
			if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
				return nil, fmt.Errorf("agentfleet: invalid counter %s", item.name)
			}
			key := ""
			for _, labelName := range []string{"event", "result", "reason", "direction"} {
				for _, label := range metric.Label {
					if label.GetName() == labelName {
						if key != "" {
							key += "|"
						}
						key += label.GetValue()
					}
				}
			}
			item.dst[key] += value
		}
	}
	return evidence, nil
}
