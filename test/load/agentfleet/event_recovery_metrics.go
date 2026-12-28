package agentfleet

import (
	"context"
	"errors"
	"math"
	"os"
)

// EventRecoveryMetricSource binds one claim_expired baseline/final delta to the
// isolated recovery run. A shared unscoped metric source is not acceptable.
type EventRecoveryMetricSource interface {
	StartEventRecoveryMetric(context.Context) error
	ClaimExpiredDelta(context.Context) (int, error)
}

type PrometheusEventRecoveryMetricSource struct {
	Client   *PrometheusClient
	Isolated bool
	baseline float64
	started  bool
}

func (p *PrometheusEventRecoveryMetricSource) StartEventRecoveryMetric(ctx context.Context) error {
	if p == nil || p.Client == nil || !p.Isolated {
		return errors.New("event recovery: isolated run-local metric source is required")
	}
	if p.started {
		return errors.New("event recovery: metric baseline was already recorded")
	}
	value, err := p.value(ctx)
	if err != nil {
		return err
	}
	p.baseline = value
	p.started = true
	return nil
}

func (p *PrometheusEventRecoveryMetricSource) ClaimExpiredDelta(ctx context.Context) (int, error) {
	if p == nil || !p.started {
		return 0, errors.New("event recovery: metric baseline is missing")
	}
	value, err := p.value(ctx)
	if err != nil {
		return 0, err
	}
	delta := value - p.baseline
	if delta < 0 || math.IsNaN(delta) || math.IsInf(delta, 0) || delta != math.Trunc(delta) || delta > math.MaxInt {
		return 0, errors.New("event recovery: invalid claim_expired metric delta")
	}
	return int(delta), nil
}

// LastSuccessStaleness collects optional per-handler freshness evidence. It is
// deliberately outside ClaimExpiredDelta and the fixed recovery verdict.
func (p *PrometheusEventRecoveryMetricSource) LastSuccessStaleness(ctx context.Context) ([]ServiceMetricSample, error) {
	if p == nil || p.Client == nil || !p.Isolated {
		return nil, errors.New("event recovery: isolated freshness metric source is required")
	}
	raw, err := p.Client.Query(ctx, `max(time() - inari_outbox_delivery_last_success_timestamp_seconds{service_name="inari-server"}) by (handler)`)
	if err != nil {
		return nil, err
	}
	return prometheusVectorAllowEmpty(raw)
}

func (p *PrometheusEventRecoveryMetricSource) value(ctx context.Context) (float64, error) {
	raw, err := p.Client.Query(ctx, `sum(inari_outbox_delivery_retries_total{handler="authz-tuple-writer",reason="claim_expired"}) or vector(0)`)
	if err != nil {
		return 0, err
	}
	return prometheusScalar(raw)
}

func newRecoveryMetricSourceFromEnv() EventRecoveryMetricSource {
	endpoint := os.Getenv("AGENTFLEET_RECOVERY_PROMETHEUS_URL")
	if endpoint == "" {
		return nil
	}
	return &PrometheusEventRecoveryMetricSource{
		Client: &PrometheusClient{Endpoint: endpoint}, Isolated: os.Getenv("AGENTFLEET_RECOVERY_METRICS_ISOLATED") == "true",
	}
}
