package agentgateway

import (
	"context"
	"time"
)

// Metrics is the module-local telemetry seam. Wave 4 registers these bounded
// operation/result measurements with the shared exporter; identifiers never
// become metric labels.
type Metrics interface {
	SessionEvent(ctx context.Context, operation, result string)
	SessionRenewal(ctx context.Context, renewed, lost int, duration time.Duration, err error)
	ListenerEvent(ctx context.Context, result string)
	CommandEvent(ctx context.Context, operation, result string)
	CommandDuration(ctx context.Context, operation, result string, duration time.Duration)
	CommandBatch(ctx context.Context, size int)
}

// WithMetrics attaches module-local telemetry without importing shared wiring.
func (g *Gateway) WithMetrics(m Metrics) *Gateway {
	if m != nil {
		g.metrics = m
	}
	return g
}

func (g *Gateway) sessionEvent(ctx context.Context, operation, result string) {
	if g.metrics != nil {
		g.metrics.SessionEvent(ctx, operation, result)
	}
}

func (g *Gateway) listenerEvent(ctx context.Context, result string) {
	if g.metrics != nil {
		g.metrics.ListenerEvent(ctx, result)
	}
}

func (g *Gateway) commandEvent(ctx context.Context, operation, result string) {
	if g.metrics != nil {
		g.metrics.CommandEvent(ctx, operation, result)
	}
}

func (g *Gateway) commandDuration(ctx context.Context, operation, result string, duration time.Duration) {
	if g.metrics != nil {
		g.metrics.CommandDuration(ctx, operation, result, duration)
	}
}

func (g *Gateway) commandBatch(ctx context.Context, size int) {
	if g.metrics != nil {
		g.metrics.CommandBatch(ctx, size)
	}
}
