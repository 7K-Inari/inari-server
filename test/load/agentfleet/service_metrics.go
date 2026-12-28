package agentfleet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"

	io_prometheus_client "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

type ServiceMetricSample struct {
	Labels map[string]string `json:"labels,omitempty"`
	Value  float64           `json:"value"`
}

type ServiceMetricEvidence struct {
	Queries          map[string][]ServiceMetricSample `json:"queries,omitempty"`
	GlobalComparison *GlobalSessionComparison         `json:"globalComparison,omitempty"`
	Kubeproxy        *KubeproxyMetricEvidence         `json:"kubeproxy,omitempty"`
}

type GlobalSessionComparison struct {
	DatabaseCount int64   `json:"databaseCount"`
	MetricMax     float64 `json:"metricMax"`
	Matches       bool    `json:"matches"`
}

type ServiceHistogramEvidence struct {
	Buckets     []float64 `json:"buckets"`
	SampleCount uint64    `json:"sampleCount"`
}

type ServiceEndpointEvidence struct {
	EndpointID       string                              `json:"endpointId"`
	GlobalSessions   *float64                            `json:"globalSessions,omitempty"`
	LocalSessions    *float64                            `json:"localSessions,omitempty"`
	ResourceIdentity map[string]string                   `json:"resourceIdentity,omitempty"`
	Histograms       map[string]ServiceHistogramEvidence `json:"histograms,omitempty"`
	OwnershipSamples uint64                              `json:"ownershipSamples"`
}

type DirectedServiceMetricEvidence struct {
	Endpoints         []ServiceEndpointEvidence `json:"endpoints"`
	DatabaseCount     int64                     `json:"databaseCount"`
	MaxGlobalSessions float64                   `json:"maxGlobalSessions"`
	GlobalMatchesDB   bool                      `json:"globalMatchesDb"`
	GlobalValuesAgree bool                      `json:"globalValuesAgree"`
	StaleLocalDrained bool                      `json:"staleLocalDrained"`
	OwnershipObserved bool                      `json:"ownershipObserved"`
}

var (
	canonicalCommandACKSeconds = []float64{0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30, 60}
	canonicalSyncSeconds       = []float64{0.5, 1, 5, 10, 30, 60, 120, 180, 300, 600}
	canonicalEventSeconds      = []float64{0.01, 0.05, 0.1, 0.5, 1, 2, 5, 10, 30, 60, 300}
)

func forbiddenMetricLabel(name string) bool {
	if _, allowed := evidenceLabelAllowlist[name]; allowed {
		return false
	}
	if strings.HasPrefix(name, "otel_scope_") {
		return false
	}
	for _, prefix := range []string{
		"cluster", "tenant", "org", "session", "command", "owner", "user", "pod",
		"k8s", "token", "payload", "request", "raw_url", "error_message",
	} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func validateScrapeLabels(familyName string, metric *io_prometheus_client.Metric, resource map[string]string) error {
	for _, label := range metric.Label {
		name, value := label.GetName(), label.GetValue()
		if strings.HasPrefix(familyName, "inari_") && forbiddenMetricLabel(name) {
			return fmt.Errorf("agentfleet: forbidden service metric label %s", name)
		}
		switch name {
		case "service_name":
			if value != "inari-server" {
				return fmt.Errorf("agentfleet: unexpected service_name on server scrape")
			}
			resource[name] = value
		case "service_version", "service_instance_id", "deployment_environment_name":
			resource[name] = value
		}
	}
	return nil
}

func gaugeValue(family *io_prometheus_client.MetricFamily) (float64, error) {
	if family.GetType() != io_prometheus_client.MetricType_GAUGE || len(family.Metric) != 1 {
		return 0, fmt.Errorf("agentfleet: %s must have one gauge sample", family.GetName())
	}
	value := family.Metric[0].GetGauge().GetValue()
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return 0, fmt.Errorf("agentfleet: %s gauge is not finite", family.GetName())
	}
	return value, nil
}

func histogramEvidence(family *io_prometheus_client.MetricFamily, expected []float64) (ServiceHistogramEvidence, error) {
	if family.GetType() != io_prometheus_client.MetricType_HISTOGRAM || len(family.Metric) == 0 {
		return ServiceHistogramEvidence{}, fmt.Errorf("agentfleet: %s must be a populated histogram", family.GetName())
	}
	evidence := ServiceHistogramEvidence{Buckets: append([]float64(nil), expected...)}
	for _, metric := range family.Metric {
		histogram := metric.GetHistogram()
		if len(histogram.Bucket) != len(expected)+1 || !math.IsInf(histogram.Bucket[len(histogram.Bucket)-1].GetUpperBound(), 1) {
			return ServiceHistogramEvidence{}, fmt.Errorf("agentfleet: %s buckets do not match the canonical set", family.GetName())
		}
		for i, boundary := range expected {
			if histogram.Bucket[i].GetUpperBound() != boundary {
				return ServiceHistogramEvidence{}, fmt.Errorf("agentfleet: %s bucket %d = %v, want %v", family.GetName(), i, histogram.Bucket[i].GetUpperBound(), boundary)
			}
		}
		evidence.SampleCount += histogram.GetSampleCount()
	}
	return evidence, nil
}

func directedMetricsAddress(endpointID string) (string, bool) {
	switch endpointID {
	case "server-a":
		return "127.0.0.1:18501", true
	case "server-b":
		return "127.0.0.1:18502", true
	default:
		return "", false
	}
}

func scrapeDirectedServiceMetrics(ctx context.Context, client *http.Client, endpointID, address string) (ServiceEndpointEvidence, error) {
	expected, ok := directedMetricsAddress(endpointID)
	if !ok || address != expected {
		return ServiceEndpointEvidence{}, errors.New("agentfleet: directed metrics scrape must use its fixed loopback address")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+"/metrics", nil)
	if err != nil {
		return ServiceEndpointEvidence{}, err
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return ServiceEndpointEvidence{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return ServiceEndpointEvidence{}, fmt.Errorf("agentfleet: metrics scrape returned HTTP %d", resp.StatusCode)
	}
	return parseServiceMetricScrape(endpointID, io.LimitReader(resp.Body, 4<<20))
}

func parseServiceMetricScrape(endpointID string, body io.Reader) (ServiceEndpointEvidence, error) {
	if endpointID != "server-a" && endpointID != "server-b" {
		return ServiceEndpointEvidence{}, errors.New("agentfleet: invalid metrics endpoint ID")
	}
	parser := expfmt.NewTextParser(model.LegacyValidation)
	families, err := parser.TextToMetricFamilies(body)
	if err != nil {
		return ServiceEndpointEvidence{}, fmt.Errorf("agentfleet: parse service metrics: %w", err)
	}
	evidence := ServiceEndpointEvidence{
		EndpointID: endpointID, ResourceIdentity: map[string]string{}, Histograms: map[string]ServiceHistogramEvidence{},
	}
	for name, family := range families {
		for _, metric := range family.Metric {
			if err := validateScrapeLabels(name, metric, evidence.ResourceIdentity); err != nil {
				return ServiceEndpointEvidence{}, err
			}
		}
	}
	if family := families["inari_agent_sessions_active"]; family != nil {
		value, err := gaugeValue(family)
		if err != nil {
			return ServiceEndpointEvidence{}, err
		}
		evidence.GlobalSessions = &value
	}
	if family := families["inari_agent_sessions_local"]; family != nil {
		value, err := gaugeValue(family)
		if err != nil {
			return ServiceEndpointEvidence{}, err
		}
		evidence.LocalSessions = &value
	}
	for name, expected := range map[string][]float64{
		"inari_agent_command_roundtrip_duration_seconds":             canonicalCommandACKSeconds,
		"inari_agent_sync_duration_seconds":                          canonicalSyncSeconds,
		"inari_agent_session_ownership_convergence_duration_seconds": canonicalEventSeconds,
	} {
		family := families[name]
		if family == nil {
			continue
		}
		histogram, err := histogramEvidence(family, expected)
		if err != nil {
			return ServiceEndpointEvidence{}, err
		}
		evidence.Histograms[name] = histogram
		if name == "inari_agent_session_ownership_convergence_duration_seconds" {
			evidence.OwnershipSamples = histogram.SampleCount
		}
	}
	return evidence, nil
}

func summarizeDirectedServiceMetrics(endpoints []ServiceEndpointEvidence, databaseCount int64) DirectedServiceMetricEvidence {
	summary := DirectedServiceMetricEvidence{Endpoints: append([]ServiceEndpointEvidence(nil), endpoints...), DatabaseCount: databaseCount}
	byEndpoint := map[string]ServiceEndpointEvidence{}
	for _, endpoint := range endpoints {
		byEndpoint[endpoint.EndpointID] = endpoint
	}
	a, hasA := byEndpoint["server-a"]
	b, hasB := byEndpoint["server-b"]
	if hasA && hasB && a.GlobalSessions != nil && b.GlobalSessions != nil {
		summary.MaxGlobalSessions = max(*a.GlobalSessions, *b.GlobalSessions)
		summary.GlobalValuesAgree = *a.GlobalSessions == *b.GlobalSessions
		summary.GlobalMatchesDB = summary.GlobalValuesAgree && summary.MaxGlobalSessions == float64(databaseCount)
	}
	summary.StaleLocalDrained = hasA && hasB && a.LocalSessions != nil && b.LocalSessions != nil && *a.LocalSessions == 0 && *b.LocalSessions >= 1
	summary.OwnershipObserved = hasA && a.OwnershipSamples > 0
	return summary
}
