package agentfleet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// PrometheusClient returns raw query results for external retention only.
type PrometheusClient struct {
	Endpoint   string
	HTTPClient *http.Client
}

func (c *PrometheusClient) Query(ctx context.Context, query string) (json.RawMessage, error) {
	if c.Endpoint == "" {
		return nil, errors.New("agentfleet: Prometheus endpoint is required")
	}
	endpoint := strings.TrimRight(c.Endpoint, "/") + "/api/v1/query?" + url.Values{"query": {query}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("agentfleet: Prometheus query failed")
	}
	var body struct {
		Status string          `json:"status"`
		Data   json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || body.Status != "success" {
		return nil, errors.New("agentfleet: invalid Prometheus response")
	}
	return body.Data, nil
}

type PrometheusQueryEvidence struct {
	Query string          `json:"query"`
	Data  json.RawMessage `json:"data"`
}

type canonicalServiceQuery struct {
	id         string
	expression string
	scenarios  map[string]bool
	allowEmpty bool
}

func serviceQueryScenarios(values ...string) map[string]bool {
	scenarios := map[string]bool{}
	for _, value := range values {
		scenarios[value] = true
	}
	return scenarios
}

var canonicalServiceQueries = []canonicalServiceQuery{
	{id: "query-global-agent-sessions-max", expression: `max(inari_agent_sessions_active{service_name="inari-server"})`, scenarios: serviceQueryScenarios("S1", "S2", "S3", "S4", "S5")},
	{id: "query-agent-command-availability", expression: `sum(rate(inari_agent_command_roundtrip_duration_seconds_count{service_name="inari-server",stage="total",result="success"}[5m])) by (operation) / sum(rate(inari_agent_command_roundtrip_duration_seconds_count{service_name="inari-server",stage="total",result=~"success|error"}[5m])) by (operation)`, scenarios: serviceQueryScenarios("S2")},
	{id: "query-command-ack-p95", expression: `histogram_quantile(0.95, sum(rate(inari_agent_command_roundtrip_duration_seconds_bucket{service_name="inari-server",stage="total"}[5m])) by (le, operation))`, scenarios: serviceQueryScenarios("S2")},
	{id: "query-command-ack-p99", expression: `histogram_quantile(0.99, sum(rate(inari_agent_command_roundtrip_duration_seconds_bucket{service_name="inari-server",stage="total"}[5m])) by (le, operation))`, scenarios: serviceQueryScenarios("S2")},
	{id: "query-agent-ingestion-availability", expression: `sum(rate(inari_agent_sync_duration_seconds_count{service_name="inari-server",scope="gateway",result="success"}[5m])) / sum(rate(inari_agent_sync_duration_seconds_count{service_name="inari-server",scope="gateway",result=~"success|error"}[5m]))`, scenarios: serviceQueryScenarios("S2", "S3", "S4")},
	{id: "query-fleet-resync-max", expression: `sum(rate(inari_agent_sync_duration_seconds_bucket{service_name="inari-server",scope="gateway",le="300"}[5m])) / sum(rate(inari_agent_sync_duration_seconds_count{service_name="inari-server",scope="gateway"}[5m])) == 1`, scenarios: serviceQueryScenarios("S2", "S3", "S4")},
	{id: "query-event-delivery-p95", expression: `histogram_quantile(0.95, sum(rate(inari_outbox_delivery_duration_seconds_bucket{service_name="inari-server"}[5m])) by (le, handler))`, scenarios: serviceQueryScenarios("S1", "S2", "S3", "S4", "S5")},
	{id: "query-outbox-oldest-max", expression: `max(inari_outbox_delivery_oldest_age_seconds{service_name="inari-server"}) by (handler)`, scenarios: serviceQueryScenarios("S1", "S2", "S3", "S4", "S5")},
	{id: "query-outbox-drain-max", expression: `max(inari_outbox_delivery_oldest_age_seconds{service_name="inari-server"}) by (handler) > 300`, scenarios: serviceQueryScenarios("S1", "S2", "S3", "S4", "S5")},
	{id: "query-authz-reconciliation-staleness", expression: `max(time() - inari_authz_reconciliation_last_success_timestamp_seconds{service_name="inari-server"})`, scenarios: serviceQueryScenarios("S1", "S2", "S3", "S4", "S5")},
	{id: "evidence-ownership-convergence-p95", expression: `histogram_quantile(0.95, sum(rate(inari_agent_session_ownership_convergence_duration_seconds_bucket{service_name="inari-server"}[5m])) by (le, result))`, scenarios: serviceQueryScenarios("S1", "S2", "S3", "S4", "S5"), allowEmpty: true},
	{id: "evidence-outbox-last-success-staleness", expression: `max(time() - inari_outbox_delivery_last_success_timestamp_seconds{service_name="inari-server"}) by (handler)`, scenarios: serviceQueryScenarios("S1", "S2", "S3", "S4", "S5"), allowEmpty: true},
}

func serviceQueriesForScenario(scenario string) []canonicalServiceQuery {
	queries := []canonicalServiceQuery{}
	for _, query := range canonicalServiceQueries {
		if query.scenarios[scenario] {
			queries = append(queries, query)
		}
	}
	return queries
}

var evidenceLabelAllowlist = map[string]bool{
	"service_name": true, "service_version": true, "service_instance_id": true,
	"deployment_environment_name": true, "operation": true, "handler": true,
	"le": true, "sync_kind": true, "result": true, "stage": true, "scope": true,
	"outcome": true, "reason": true, "sync": true,
}

func prometheusVector(raw json.RawMessage) ([]ServiceMetricSample, error) {
	return parsePrometheusVector(raw, false)
}

func prometheusVectorAllowEmpty(raw json.RawMessage) ([]ServiceMetricSample, error) {
	return parsePrometheusVector(raw, true)
}

func parsePrometheusVector(raw json.RawMessage, allowEmpty bool) ([]ServiceMetricSample, error) {
	var body struct {
		Result []struct {
			Metric map[string]string `json:"metric"`
			Value  [2]any            `json:"value"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, errors.New("agentfleet: Prometheus vector result is missing")
	}
	if len(body.Result) == 0 {
		if !allowEmpty || body.Result == nil {
			return nil, errors.New("agentfleet: Prometheus vector result is missing")
		}
		return []ServiceMetricSample{}, nil
	}
	samples := make([]ServiceMetricSample, 0, len(body.Result))
	for _, result := range body.Result {
		text, ok := result.Value[1].(string)
		if !ok {
			return nil, errors.New("agentfleet: Prometheus vector value is not a string")
		}
		value, err := strconv.ParseFloat(text, 64)
		if err != nil || math.IsNaN(value) || math.IsInf(value, 0) {
			return nil, errors.New("agentfleet: Prometheus vector value is invalid")
		}
		labels := map[string]string{}
		for name, label := range result.Metric {
			if evidenceLabelAllowlist[name] {
				labels[name] = label
			}
		}
		samples = append(samples, ServiceMetricSample{Labels: labels, Value: value})
	}
	return samples, nil
}

func compareGlobalSessionSamples(samples []ServiceMetricSample, databaseCount int64) (*GlobalSessionComparison, error) {
	if len(samples) == 0 {
		return nil, errors.New("agentfleet: global session metric is missing")
	}
	metricMax := samples[0].Value
	for _, sample := range samples[1:] {
		metricMax = max(metricMax, sample.Value)
	}
	return &GlobalSessionComparison{DatabaseCount: databaseCount, MetricMax: metricMax, Matches: metricMax == float64(databaseCount)}, nil
}

func prometheusScalar(raw json.RawMessage) (float64, error) {
	var body struct {
		Result []struct {
			Value [2]any `json:"value"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || len(body.Result) == 0 {
		return 0, errors.New("agentfleet: Prometheus scalar result is missing")
	}
	text, ok := body.Result[0].Value[1].(string)
	if !ok {
		return 0, errors.New("agentfleet: Prometheus scalar value is not a string")
	}
	value, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsNaN(value) || math.IsInf(value, 0) {
		return 0, errors.New("agentfleet: Prometheus scalar value is invalid")
	}
	return value, nil
}

func (o *Orchestrator) collectPrometheusEvidence(ctx context.Context, scenario string, result *ScenarioResult) error {
	if o.opts.Prometheus == nil {
		return errors.New("agentfleet: Prometheus evidence is required")
	}
	queries := []struct {
		name  string
		query string
	}{
		{name: "server-cpu-cores", query: `sum(rate(container_cpu_usage_seconds_total{namespace="inari-e2e",container="server"}[5m]))`},
		{name: "server-memory-bytes", query: `sum(container_memory_working_set_bytes{namespace="inari-e2e",container="server"})`},
		{name: "postgres-cpu-cores", query: `sum(rate(container_cpu_usage_seconds_total{namespace="inari-e2e",container="postgres"}[5m]))`},
		{name: "postgres-memory-bytes", query: `sum(container_memory_working_set_bytes{namespace="inari-e2e",container="postgres"})`},
		{name: "openfga-check-p99-seconds", query: `histogram_quantile(0.99, sum(rate(grpc_server_handling_seconds_bucket{grpc_method="Check"}[5m])) by (le))`},
		{name: "openfga-list-p99-seconds", query: `histogram_quantile(0.99, sum(rate(grpc_server_handling_seconds_bucket{grpc_method="ListObjects"}[5m])) by (le))`},
	}
	var errs []error
	for _, item := range queries {
		raw, err := o.opts.Prometheus.Query(ctx, item.query)
		if err == nil {
			_, err = prometheusScalar(raw)
		}
		if err == nil {
			err = o.recordEvidence(result, scenario, "prometheus-"+item.name, PrometheusQueryEvidence{Query: item.query, Data: raw})
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("agentfleet: Prometheus %s: %w", item.name, err))
			continue
		}
		if strings.HasPrefix(item.name, "openfga-") {
			value, _ := prometheusScalar(raw)
			if item.name == "openfga-check-p99-seconds" {
				result.Metrics.OpenFGACheckP99MS = value * 1000
			} else {
				result.Metrics.OpenFGAListP99MS = value * 1000
			}
		}
	}
	serviceQueries := serviceQueriesForScenario(scenario)
	if len(serviceQueries) > 0 {
		result.ServiceMetricEvidence = &ServiceMetricEvidence{Queries: map[string][]ServiceMetricSample{}}
	}
	for _, item := range serviceQueries {
		raw, err := o.opts.Prometheus.Query(ctx, item.expression)
		var samples []ServiceMetricSample
		if err == nil {
			if item.allowEmpty {
				samples, err = prometheusVectorAllowEmpty(raw)
			} else {
				samples, err = prometheusVector(raw)
			}
		}
		if err == nil {
			err = o.recordEvidence(result, scenario, "prometheus-"+item.id, PrometheusQueryEvidence{Query: item.expression, Data: raw})
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("agentfleet: Prometheus %s: %w", item.id, err))
			continue
		}
		result.ServiceMetricEvidence.Queries[item.id] = samples
		if item.id == "query-global-agent-sessions-max" && o.database != nil {
			count, countErr := countLiveAgentSessions(ctx, o.database)
			if countErr != nil {
				errs = append(errs, fmt.Errorf("agentfleet: DB global session comparison: %w", countErr))
				continue
			}
			comparison, comparisonErr := compareGlobalSessionSamples(samples, count)
			if comparisonErr != nil {
				errs = append(errs, comparisonErr)
				continue
			}
			result.ServiceMetricEvidence.GlobalComparison = comparison
			if !comparison.Matches {
				errs = append(errs, fmt.Errorf("agentfleet: global session metric max %v does not match DB count %d", comparison.MetricMax, count))
			}
		}
	}
	if err := o.collectKubeproxyEvidence(ctx, scenario, result); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (o *Orchestrator) collectKubeproxyEvidence(ctx context.Context, scenario string, result *ScenarioResult) error {
	endpoint := strings.TrimSpace(os.Getenv("AGENTFLEET_KUBEPROXY_METRICS_URL"))
	if endpoint == "" {
		return nil
	}
	if result.ServiceMetricEvidence == nil {
		result.ServiceMetricEvidence = &ServiceMetricEvidence{}
	}
	if result.ServiceMetricEvidence.Queries == nil {
		result.ServiceMetricEvidence.Queries = map[string][]ServiceMetricSample{}
	}
	var errs []error
	evidence, err := scrapeKubeproxyMetricEvidence(ctx, endpoint)
	if err != nil {
		errs = append(errs, err)
	} else {
		result.ServiceMetricEvidence.Kubeproxy = evidence
	}
	for _, item := range canonicalKubeproxyQueries {
		raw, err := o.opts.Prometheus.Query(ctx, item.expression)
		var samples []ServiceMetricSample
		if err == nil {
			samples, err = prometheusVectorAllowEmpty(raw)
		}
		if err == nil {
			err = o.recordEvidence(result, scenario, "prometheus-"+item.id, PrometheusQueryEvidence{Query: item.expression, Data: raw})
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("agentfleet: Prometheus %s: %w", item.id, err))
			continue
		}
		result.ServiceMetricEvidence.Queries[item.id] = samples
	}
	return errors.Join(errs...)
}
