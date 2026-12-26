package agentfleet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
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
	return errors.Join(errs...)
}
