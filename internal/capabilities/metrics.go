package capabilities

import (
	"context"
	"time"
)

// Metrics is the module-local telemetry seam registered by Wave 4. Operation
// names are fixed and no cluster or capability identifiers become labels.
type Metrics interface {
	CapabilityOperation(ctx context.Context, operation string, items, statements int, duration time.Duration, err error)
}

// WithMetrics attaches module-local telemetry without shared wiring.
func (s *Service) WithMetrics(m Metrics) *Service {
	s.metrics = m
	return s
}

func (s *Service) recordMetric(ctx context.Context, operation string, items, statements int, started time.Time, err error) {
	if s.metrics != nil {
		s.metrics.CapabilityOperation(ctx, operation, items, statements, time.Since(started), err)
	}
}
