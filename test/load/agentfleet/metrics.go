package agentfleet

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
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
