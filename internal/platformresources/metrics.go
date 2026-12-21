package platformresources

import (
	"context"

	"github.com/7K-Inari/inari-server/internal/types"
)

// Metrics is the module-local status telemetry seam. Kind and result use only
// existing bounded enum values.
type Metrics interface {
	StatusResult(ctx context.Context, kind, result string)
}

// WithMetrics attaches module-local telemetry without shared wiring.
func (s *Service) WithMetrics(m Metrics) *Service {
	s.metrics = m
	return s
}

func (s *Service) recordStatus(ctx context.Context, kind types.PlatformResourceKind, matched, changed bool) {
	if s.metrics == nil {
		return
	}
	result := "changed"
	if !matched {
		result = "unmatched"
	} else if !changed {
		result = "unchanged"
	}
	s.metrics.StatusResult(ctx, string(kind), result)
}
