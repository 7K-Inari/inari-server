package audit

import (
	"context"
	"time"
)

// DeliveryOutcome is the durable result of one handler invocation.
type DeliveryOutcome string

const (
	OutcomeDelivered  DeliveryOutcome = "delivered"
	OutcomeRetry      DeliveryOutcome = "retry"
	OutcomeDeadLetter DeliveryOutcome = "dead_letter"
	OutcomeLost       DeliveryOutcome = "outcome_lost"
)

// RetryReason is a bounded retry classification suitable for metric labels.
type RetryReason string

const (
	RetryHandlerError RetryReason = "handler_error"
	RetryClaimExpired RetryReason = "claim_expired"
	RetryShutdown     RetryReason = "shutdown"
)

// Metrics is the module-local observability seam wired to the shared exporter in W4.
type Metrics interface {
	RecordDelivery(ctx context.Context, handler string, outcome DeliveryOutcome, duration time.Duration)
	RecordRetry(ctx context.Context, handler string, reason RetryReason)
	RecordBacklog(ctx context.Context, handler string, snapshot BacklogSnapshot)
	RecordReplay(ctx context.Context, handler, result string, count int)
	RecordRetention(ctx context.Context, result string, count int)
	RecordListener(ctx context.Context, result string)
}

type noopMetrics struct{}

func (noopMetrics) RecordDelivery(context.Context, string, DeliveryOutcome, time.Duration) {}
func (noopMetrics) RecordRetry(context.Context, string, RetryReason)                       {}
func (noopMetrics) RecordBacklog(context.Context, string, BacklogSnapshot)                 {}
func (noopMetrics) RecordReplay(context.Context, string, string, int)                      {}
func (noopMetrics) RecordRetention(context.Context, string, int)                           {}
func (noopMetrics) RecordListener(context.Context, string)                                 {}
