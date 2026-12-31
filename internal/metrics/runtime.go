package metrics

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/db"
)

var (
	outboxDeliveryOutcomes         metric.Int64Counter
	outboxDeliveryDuration         metric.Float64Histogram
	outboxDeliveryLastSuccess      metric.Float64Gauge
	outboxBacklog                  metric.Int64Gauge
	outboxOldestAge                metric.Float64Gauge
	outboxDeadLetters              metric.Int64Gauge
	outboxRetries                  metric.Int64Counter
	outboxListenerEvents           metric.Int64Counter
	outboxReplayEvents             metric.Int64Counter
	outboxRetentionEvents          metric.Int64Counter
	agentSessionEvents             metric.Int64Counter
	agentSessionsActive            metric.Int64ObservableGauge
	agentSessionsLocal             metric.Int64ObservableGauge
	agentRenewalOperations         metric.Int64Counter
	agentRenewalSessions           metric.Int64Counter
	agentRenewalDuration           metric.Float64Histogram
	agentListenerEvents            metric.Int64Counter
	agentCommandEvents             metric.Int64Counter
	agentCommandDuration           metric.Float64Histogram
	agentCommandRoundtripDuration  metric.Float64Histogram
	agentCommandBatchSize          metric.Int64Histogram
	agentSyncDuration              metric.Float64Histogram
	agentOwnershipConvergence      metric.Float64Histogram
	agentRegistrationDuration      metric.Float64Histogram
	agentRegistrationEvents        metric.Int64Counter
	agentStreamEstablishDuration   metric.Float64Histogram
	agentStreamEstablishEvents     metric.Int64Counter
	capabilityOperations           metric.Int64Counter
	capabilityItems                metric.Int64Counter
	capabilityStatements           metric.Int64Counter
	capabilityDuration             metric.Float64Histogram
	statusReports                  metric.Int64Counter
	authzRebuildOperations         metric.Int64Counter
	authzRebuildDuration           metric.Float64Histogram
	authzRebuildLastSuccess        metric.Float64Gauge
	authzReconciliationOperations  metric.Int64Counter
	authzReconciliationDuration    metric.Float64Histogram
	authzReconciliationLastSuccess metric.Float64Gauge
	poolMaxConnections             metric.Int64Gauge
	poolTotalConnections           metric.Int64Gauge
	poolAcquiredConnections        metric.Int64Gauge
	poolIdleConnections            metric.Int64Gauge
	poolConstructingConnections    metric.Int64Gauge
	poolAcquireCount               metric.Int64Counter
	poolAcquireDuration            metric.Float64Counter
	poolEmptyAcquires              metric.Int64Counter
	poolCanceledAcquires           metric.Int64Counter
)

// initializeRuntimeInstruments requires instrumentsMu to be held for writing.
func initializeRuntimeInstruments() {
	outboxLastSuccessMu.Lock()
	outboxLastSuccessSeconds = map[string]int64{}
	outboxLastSuccessMu.Unlock()
	outboxDeliveryOutcomes, _ = meter.Int64Counter("inari.outbox.delivery.outcomes")
	outboxDeliveryDuration, _ = meter.Float64Histogram("inari.outbox.delivery.duration", metric.WithUnit("s"))
	outboxDeliveryLastSuccess, _ = meter.Float64Gauge("inari.outbox.delivery.last_success_timestamp", metric.WithUnit("s"))
	outboxBacklog, _ = meter.Int64Gauge("inari.outbox.delivery.backlog")
	outboxOldestAge, _ = meter.Float64Gauge("inari.outbox.delivery.oldest_age", metric.WithUnit("s"))
	outboxDeadLetters, _ = meter.Int64Gauge("inari.outbox.delivery.dead_letters")
	outboxRetries, _ = meter.Int64Counter("inari.outbox.delivery.retries")
	outboxListenerEvents, _ = meter.Int64Counter("inari.outbox.listener.events")
	outboxReplayEvents, _ = meter.Int64Counter("inari.outbox.replay.events")
	outboxRetentionEvents, _ = meter.Int64Counter("inari.outbox.retention.events")
	agentSessionEvents, _ = meter.Int64Counter("inari.agent.session.events")
	agentSessionsActive, _ = meter.Int64ObservableGauge("inari.agent.sessions.active")
	agentSessionsLocal, _ = meter.Int64ObservableGauge("inari.agent.sessions.local")
	agentRenewalOperations, _ = meter.Int64Counter("inari.agent.session.renewal.operations")
	agentRenewalSessions, _ = meter.Int64Counter("inari.agent.session.renewal.sessions")
	agentRenewalDuration, _ = meter.Float64Histogram("inari.agent.session.renewal.duration", metric.WithUnit("s"))
	agentListenerEvents, _ = meter.Int64Counter("inari.agent.listener.events")
	agentCommandEvents, _ = meter.Int64Counter("inari.agent.command.events")
	agentCommandDuration, _ = meter.Float64Histogram("inari.agent.command.duration", metric.WithUnit("s"))
	agentCommandRoundtripDuration, _ = meter.Float64Histogram("inari.agent.command.roundtrip.duration", metric.WithUnit("s"))
	agentCommandBatchSize, _ = meter.Int64Histogram("inari.agent.command.delivered_batch.size")
	agentSyncDuration, _ = meter.Float64Histogram("inari.agent.sync.duration", metric.WithUnit("s"))
	agentOwnershipConvergence, _ = meter.Float64Histogram("inari.agent.session.ownership.convergence.duration", metric.WithUnit("s"))
	agentRegistrationDuration, _ = meter.Float64Histogram("inari.agent.registration.duration", metric.WithUnit("s"))
	agentRegistrationEvents, _ = meter.Int64Counter("inari.agent.registration.events")
	agentStreamEstablishDuration, _ = meter.Float64Histogram("inari.agent.stream.establish.duration", metric.WithUnit("s"))
	agentStreamEstablishEvents, _ = meter.Int64Counter("inari.agent.stream.establish.events")
	capabilityOperations, _ = meter.Int64Counter("inari.capability.operations")
	capabilityItems, _ = meter.Int64Counter("inari.capability.items")
	capabilityStatements, _ = meter.Int64Counter("inari.capability.store_statements")
	capabilityDuration, _ = meter.Float64Histogram("inari.capability.operation.duration", metric.WithUnit("s"))
	statusReports, _ = meter.Int64Counter("inari.status.reports")
	authzRebuildOperations, _ = meter.Int64Counter("inari.authz.rebuild.operations")
	authzRebuildDuration, _ = meter.Float64Histogram("inari.authz.rebuild.duration", metric.WithUnit("s"))
	authzRebuildLastSuccess, _ = meter.Float64Gauge("inari.authz.rebuild.last_success_timestamp", metric.WithUnit("s"))
	authzReconciliationOperations, _ = meter.Int64Counter("inari.authz.reconciliation.operations")
	authzReconciliationDuration, _ = meter.Float64Histogram("inari.authz.reconciliation.duration", metric.WithUnit("s"))
	authzReconciliationLastSuccess, _ = meter.Float64Gauge("inari.authz.reconciliation.last_success_timestamp", metric.WithUnit("s"))
	poolMaxConnections, _ = meter.Int64Gauge("inari.db.pool.max_connections")
	poolTotalConnections, _ = meter.Int64Gauge("inari.db.pool.total_connections")
	poolAcquiredConnections, _ = meter.Int64Gauge("inari.db.pool.acquired_connections")
	poolIdleConnections, _ = meter.Int64Gauge("inari.db.pool.idle_connections")
	poolConstructingConnections, _ = meter.Int64Gauge("inari.db.pool.constructing_connections")
	poolAcquireCount, _ = meter.Int64Counter("inari.db.pool.acquires")
	poolAcquireDuration, _ = meter.Float64Counter("inari.db.pool.acquire_duration", metric.WithUnit("s"))
	poolEmptyAcquires, _ = meter.Int64Counter("inari.db.pool.empty_acquires")
	poolCanceledAcquires, _ = meter.Int64Counter("inari.db.pool.canceled_acquires")
}

func operationResult(err error) string {
	if err != nil {
		return "error"
	}
	return "success"
}

// AgentSessionMetricsState holds scrape-safe snapshots. The gateway publishes
// DB state from its bounded polling loop; observable callbacks only read atomics.
type agentSessionGlobalSnapshot struct {
	count int64
}

type AgentSessionMetricsState struct {
	global atomic.Pointer[agentSessionGlobalSnapshot]
	local  atomic.Int64
}

// PublishGlobal replaces the cluster-wide DB snapshot. Invalid snapshots are
// deliberately omitted rather than exported as zero or retained stale values.
func (s *AgentSessionMetricsState) PublishGlobal(count int64, valid bool) {
	if s == nil {
		return
	}
	if count < 0 {
		count = 0
	}
	if !valid {
		s.global.Store(nil)
		return
	}
	s.global.Store(&agentSessionGlobalSnapshot{count: count})
}

// PublishLocal replaces the exact process-local registry length.
func (s *AgentSessionMetricsState) PublishLocal(count int) {
	if s == nil {
		return
	}
	if count < 0 {
		count = 0
	}
	s.local.Store(int64(count))
}

func (s *AgentSessionMetricsState) globalSnapshot() (int64, bool) {
	if s == nil {
		return 0, false
	}
	snapshot := s.global.Load()
	if snapshot == nil {
		return 0, false
	}
	return snapshot.count, true
}

func (s *AgentSessionMetricsState) localSnapshot() int64 {
	if s == nil {
		return 0
	}
	return s.local.Load()
}

var (
	outboxLastSuccessMu      sync.Mutex
	outboxLastSuccessSeconds = map[string]int64{}
)

var registeredOutboxHandlers = map[string]struct{}{
	// Legacy names remain only so immutable delivery history stays observable.
	"authz-tuple-writer": {}, "resource-target-authz": {}, "iam-reprojection": {}, "iam-approval-resume": {}, "notifications": {},
	"orchestrator-resume": {}, "policy-distribute": {}, "tzf-resume": {},
	"tenant-deletion-resume": {}, "fleet-resume": {}, "scaffold-resume": {},
	"addons-fleet-reconcile": {}, "clusterdex-reconcile": {},
	"git-webhook-finalizer": {}, "rbac-materialize": {},
}

// IsRegisteredOutboxHandler reports whether handler is part of the finite
// production registration set authorized for the last-success timestamp.
func IsRegisteredOutboxHandler(handler string) bool {
	_, ok := registeredOutboxHandlers[handler]
	return ok
}

// OutboxMetrics adapts the worker's narrow telemetry interface.
type OutboxMetrics struct{}

func recordOutboxLastSuccess(ctx context.Context, handler string, unixSeconds int64) {
	instrumentsMu.RLock()
	defer instrumentsMu.RUnlock()
	recordOutboxLastSuccessLocked(ctx, handler, unixSeconds)
}

// recordOutboxLastSuccessLocked requires instrumentsMu to be held for reading.
func recordOutboxLastSuccessLocked(ctx context.Context, handler string, unixSeconds int64) {
	if !IsRegisteredOutboxHandler(handler) {
		return
	}
	outboxLastSuccessMu.Lock()
	defer outboxLastSuccessMu.Unlock()
	if unixSeconds <= outboxLastSuccessSeconds[handler] {
		return
	}
	outboxDeliveryLastSuccess.Record(ctx, float64(unixSeconds), metric.WithAttributes(attribute.String("handler", handler)))
	outboxLastSuccessSeconds[handler] = unixSeconds
}

func (OutboxMetrics) RecordDelivery(ctx context.Context, handler string, outcome audit.DeliveryOutcome, duration time.Duration) {
	instrumentsMu.RLock()
	defer instrumentsMu.RUnlock()
	attrs := metric.WithAttributes(attribute.String("handler", handler), attribute.String("outcome", string(outcome)))
	outboxDeliveryOutcomes.Add(ctx, 1, attrs)
	outboxDeliveryDuration.Record(ctx, duration.Seconds(), attrs)
	if outcome == audit.OutcomeDelivered {
		recordOutboxLastSuccessLocked(ctx, handler, time.Now().Unix())
	}
}
func (OutboxMetrics) RecordRetry(ctx context.Context, handler string, reason audit.RetryReason) {
	instrumentsMu.RLock()
	defer instrumentsMu.RUnlock()
	outboxRetries.Add(ctx, 1, metric.WithAttributes(attribute.String("handler", handler), attribute.String("reason", string(reason))))
}
func (OutboxMetrics) RecordBacklog(ctx context.Context, handler string, snapshot audit.BacklogSnapshot) {
	instrumentsMu.RLock()
	defer instrumentsMu.RUnlock()
	attrs := metric.WithAttributes(attribute.String("handler", handler))
	outboxBacklog.Record(ctx, snapshot.Backlog, attrs)
	outboxOldestAge.Record(ctx, snapshot.OldestUndeliveredAge.Seconds(), attrs)
	outboxDeadLetters.Record(ctx, snapshot.DeadLetters, attrs)
}
func (OutboxMetrics) RecordReplay(ctx context.Context, handler, result string, count int) {
	instrumentsMu.RLock()
	defer instrumentsMu.RUnlock()
	outboxReplayEvents.Add(ctx, int64(count), metric.WithAttributes(attribute.String("handler", handler), attribute.String("result", result)))
}
func (OutboxMetrics) RecordRetention(ctx context.Context, result string, count int) {
	instrumentsMu.RLock()
	defer instrumentsMu.RUnlock()
	outboxRetentionEvents.Add(ctx, int64(count), metric.WithAttributes(attribute.String("result", result)))
}
func (OutboxMetrics) RecordListener(ctx context.Context, result string) {
	instrumentsMu.RLock()
	defer instrumentsMu.RUnlock()
	outboxListenerEvents.Add(ctx, 1, metric.WithAttributes(attribute.String("result", result)))
}

// AgentGatewayMetrics adapts session, listener and command telemetry.
type AgentGatewayMetrics struct {
	sessions *AgentSessionMetricsState
}

// NewAgentGatewayMetrics shares the server's explicit session snapshot state.
// The zero value remains a valid event-only adapter for isolated module tests.
func NewAgentGatewayMetrics(sessions *AgentSessionMetricsState) AgentGatewayMetrics {
	return AgentGatewayMetrics{sessions: sessions}
}

func (AgentGatewayMetrics) SessionEvent(ctx context.Context, operation, result string) {
	instrumentsMu.RLock()
	defer instrumentsMu.RUnlock()
	attrs := metric.WithAttributes(attribute.String("operation", operation), attribute.String("result", result))
	agentSessionEvents.Add(ctx, 1, attrs)
}
func (m AgentGatewayMetrics) GlobalSessions(_ context.Context, count int64, valid bool) {
	m.sessions.PublishGlobal(count, valid)
}
func (m AgentGatewayMetrics) LocalSessions(_ context.Context, count int) {
	m.sessions.PublishLocal(count)
}
func (AgentGatewayMetrics) SessionRenewal(ctx context.Context, renewed, lost int, duration time.Duration, err error) {
	instrumentsMu.RLock()
	defer instrumentsMu.RUnlock()
	result := operationResult(err)
	agentRenewalOperations.Add(ctx, 1, metric.WithAttributes(attribute.String("result", result)))
	agentRenewalSessions.Add(ctx, int64(renewed), metric.WithAttributes(attribute.String("result", "renewed")))
	agentRenewalSessions.Add(ctx, int64(lost), metric.WithAttributes(attribute.String("result", "lost")))
	agentRenewalDuration.Record(ctx, duration.Seconds(), metric.WithAttributes(attribute.String("result", result)))
}
func (AgentGatewayMetrics) ListenerEvent(ctx context.Context, result string) {
	instrumentsMu.RLock()
	defer instrumentsMu.RUnlock()
	agentListenerEvents.Add(ctx, 1, metric.WithAttributes(attribute.String("result", result)))
}
func (AgentGatewayMetrics) CommandEvent(ctx context.Context, operation, result string) {
	instrumentsMu.RLock()
	defer instrumentsMu.RUnlock()
	agentCommandEvents.Add(ctx, 1, metric.WithAttributes(attribute.String("operation", operation), attribute.String("result", result)))
}
func (AgentGatewayMetrics) CommandDuration(ctx context.Context, operation, result string, duration time.Duration) {
	instrumentsMu.RLock()
	defer instrumentsMu.RUnlock()
	agentCommandDuration.Record(ctx, duration.Seconds(), metric.WithAttributes(attribute.String("operation", operation), attribute.String("result", result)))
}

func finiteMetricValue(value string, allowed ...string) string {
	for _, candidate := range allowed {
		if value == candidate {
			return value
		}
	}
	return "other"
}

func nonNegativeSeconds(duration time.Duration) float64 {
	if duration < 0 {
		return 0
	}
	return duration.Seconds()
}

func (AgentGatewayMetrics) CommandRoundtrip(ctx context.Context, operation, result, stage string, duration time.Duration) {
	instrumentsMu.RLock()
	defer instrumentsMu.RUnlock()
	operation = finiteMetricValue(operation,
		"register_argocd_app", "register_argocd_appset", "register_argocd_app_manifest", "invoke_action", "resync")
	result = finiteMetricValue(result, "success", "error", "quality", "client_canceled")
	stage = finiteMetricValue(stage, "dispatch_wait", "delivery", "execution", "ack_processing", "total")
	agentCommandRoundtripDuration.Record(ctx, nonNegativeSeconds(duration), metric.WithAttributes(
		attribute.String("operation", operation), attribute.String("result", result), attribute.String("stage", stage),
	))
}

func (AgentGatewayMetrics) Sync(ctx context.Context, syncKind string, duration time.Duration, err error) {
	instrumentsMu.RLock()
	defer instrumentsMu.RUnlock()
	syncKind = finiteMetricValue(syncKind, "incremental", "full", "resync", "status", "capability")
	agentSyncDuration.Record(ctx, nonNegativeSeconds(duration), metric.WithAttributes(
		attribute.String("sync_kind", syncKind), attribute.String("result", operationResult(err)), attribute.String("scope", "gateway"),
	))
}

func (AgentGatewayMetrics) OwnershipConvergence(ctx context.Context, duration time.Duration, err error) {
	instrumentsMu.RLock()
	defer instrumentsMu.RUnlock()
	agentOwnershipConvergence.Record(ctx, nonNegativeSeconds(duration), metric.WithAttributes(attribute.String("result", operationResult(err))))
}

func (AgentGatewayMetrics) CommandBatch(ctx context.Context, size int) {
	instrumentsMu.RLock()
	defer instrumentsMu.RUnlock()
	agentCommandBatchSize.Record(ctx, int64(size))
}

func (AgentGatewayMetrics) Registration(ctx context.Context, operation string, duration time.Duration, err error) {
	instrumentsMu.RLock()
	defer instrumentsMu.RUnlock()
	result, reason := normalizeAgentOutcome(err)
	attrs := metric.WithAttributes(
		attribute.String("operation", operation),
		attribute.String("result", result),
		attribute.String("reason", reason),
	)
	agentRegistrationEvents.Add(ctx, 1, attrs)
	agentRegistrationDuration.Record(ctx, duration.Seconds(), attrs)
}

func (AgentGatewayMetrics) StreamEstablish(ctx context.Context, duration time.Duration, err error) {
	instrumentsMu.RLock()
	defer instrumentsMu.RUnlock()
	result, reason := normalizeAgentOutcome(err)
	attrs := metric.WithAttributes(attribute.String("result", result), attribute.String("reason", reason))
	agentStreamEstablishEvents.Add(ctx, 1, attrs)
	agentStreamEstablishDuration.Record(ctx, duration.Seconds(), attrs)
}

// CapabilityMetrics adapts bounded chunk/finalize measurements.
type CapabilityMetrics struct{}

func (CapabilityMetrics) CapabilityOperation(ctx context.Context, operation string, items, statements int, duration time.Duration, err error) {
	instrumentsMu.RLock()
	defer instrumentsMu.RUnlock()
	attrs := metric.WithAttributes(attribute.String("operation", operation), attribute.String("result", operationResult(err)))
	capabilityOperations.Add(ctx, 1, attrs)
	capabilityItems.Add(ctx, int64(items), attrs)
	capabilityStatements.Add(ctx, int64(statements), attrs)
	capabilityDuration.Record(ctx, duration.Seconds(), attrs)
}

// InventoryMetrics and PlatformResourceMetrics report material-status outcomes.
type InventoryMetrics struct{}
type PlatformResourceMetrics struct{}

func (InventoryMetrics) StatusResult(ctx context.Context, route, result string) {
	instrumentsMu.RLock()
	defer instrumentsMu.RUnlock()
	statusReports.Add(ctx, 1, metric.WithAttributes(attribute.String("route", route), attribute.String("result", result)))
}
func (PlatformResourceMetrics) StatusResult(ctx context.Context, kind, result string) {
	instrumentsMu.RLock()
	defer instrumentsMu.RUnlock()
	statusReports.Add(ctx, 1, metric.WithAttributes(attribute.String("kind", kind), attribute.String("result", result)))
}

// ObserveAuthorizationRebuild records one initial/maintenance rebuild or verify.
func ObserveAuthorizationRebuild(ctx context.Context, operation string, duration time.Duration, err error) {
	instrumentsMu.RLock()
	defer instrumentsMu.RUnlock()
	result := operationResult(err)
	attrs := metric.WithAttributes(attribute.String("operation", operation), attribute.String("result", result))
	authzRebuildOperations.Add(ctx, 1, attrs)
	authzRebuildDuration.Record(ctx, duration.Seconds(), attrs)
	if err == nil {
		authzRebuildLastSuccess.Record(ctx, float64(time.Now().Unix()))
	}
}

// ObserveAuthorizationReconciliation records one bounded incremental sync.
// AuthorizationMetrics adapts the optional sync observers in owning modules.
type AuthorizationMetrics struct{}

func (AuthorizationMetrics) Reconciliation(ctx context.Context, sync string, duration time.Duration, err error) {
	ObserveAuthorizationReconciliation(ctx, sync, duration, err)
}

// PoolMetrics converts recovery-owned cumulative pgxpool.Stat snapshots into
// monotonic counter deltas while retaining point-in-time connection gauges.
// One adapter is shared by a process's polling loop.
type PoolMetrics struct {
	mu       sync.Mutex
	previous map[db.Component]poolCumulative
}

type poolCumulative struct {
	acquires int64
	duration time.Duration
	empty    int64
	canceled int64
}

func nonNegative(value int64) int64 {
	if value < 0 {
		return 0
	}
	return value
}

func counterDelta(current, previous int64, havePrevious bool) int64 {
	current = nonNegative(current)
	if !havePrevious || current < previous {
		return current
	}
	return current - previous
}

func durationCounterDelta(current, previous time.Duration, havePrevious bool) time.Duration {
	if current < 0 {
		current = 0
	}
	if !havePrevious || current < previous {
		return current
	}
	return current - previous
}

func (m *PoolMetrics) RecordPoolStats(ctx context.Context, stats db.PoolStats) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	instrumentsMu.RLock()
	defer instrumentsMu.RUnlock()
	if m.previous == nil {
		m.previous = make(map[db.Component]poolCumulative)
	}
	attrs := metric.WithAttributes(attribute.String("component", string(stats.Component)))
	poolMaxConnections.Record(ctx, int64(stats.MaxConns), attrs)
	poolTotalConnections.Record(ctx, int64(stats.TotalConns), attrs)
	poolAcquiredConnections.Record(ctx, int64(stats.AcquiredConns), attrs)
	poolIdleConnections.Record(ctx, int64(stats.IdleConns), attrs)
	poolConstructingConnections.Record(ctx, int64(stats.ConstructingConns), attrs)

	current := poolCumulative{
		acquires: nonNegative(stats.AcquireCount),
		duration: stats.AcquireDuration,
		empty:    nonNegative(stats.EmptyAcquireCount),
		canceled: nonNegative(stats.CanceledAcquireCount),
	}
	if current.duration < 0 {
		current.duration = 0
	}
	previous, ok := m.previous[stats.Component]
	if delta := counterDelta(current.acquires, previous.acquires, ok); delta > 0 {
		poolAcquireCount.Add(ctx, delta, attrs)
	}
	if delta := durationCounterDelta(current.duration, previous.duration, ok); delta > 0 {
		poolAcquireDuration.Add(ctx, delta.Seconds(), attrs)
	}
	if delta := counterDelta(current.empty, previous.empty, ok); delta > 0 {
		poolEmptyAcquires.Add(ctx, delta, attrs)
	}
	if delta := counterDelta(current.canceled, previous.canceled, ok); delta > 0 {
		poolCanceledAcquires.Add(ctx, delta, attrs)
	}
	m.previous[stats.Component] = current
}

func ObserveAuthorizationReconciliation(ctx context.Context, sync string, duration time.Duration, err error) {
	instrumentsMu.RLock()
	defer instrumentsMu.RUnlock()
	result := operationResult(err)
	attrs := metric.WithAttributes(attribute.String("sync", sync), attribute.String("result", result))
	authzReconciliationOperations.Add(ctx, 1, attrs)
	authzReconciliationDuration.Record(ctx, duration.Seconds(), attrs)
	if err == nil {
		authzReconciliationLastSuccess.Record(ctx, float64(time.Now().Unix()), metric.WithAttributes(attribute.String("sync", sync)))
	}
}
