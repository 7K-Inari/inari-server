package inventory

import "context"

// Metrics is the module-local status telemetry seam. Route and result are
// fixed bounded values; resource and tenant identifiers are never labels.
type Metrics interface {
	StatusResult(ctx context.Context, route, result string)
}

// WithMetrics attaches module-local telemetry without shared wiring.
func (s *Service) WithMetrics(m Metrics) *Service {
	s.metrics = m
	return s
}

func (s *Service) recordStatus(ctx context.Context, route string, matched, changed bool) {
	if s.metrics == nil {
		return
	}
	result := "changed"
	if !matched {
		result = "unmatched"
	} else if !changed {
		result = "unchanged"
	}
	s.metrics.StatusResult(ctx, route, result)
}
