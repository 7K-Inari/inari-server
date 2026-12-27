package metrics

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/db"
)

func TestRuntimeMetricFamiliesUseBoundedLabels(t *testing.T) {
	h := newTestMetricsHandler(t)
	ctx := context.Background()

	outbox := OutboxMetrics{}
	outbox.RecordDelivery(ctx, "notifications", audit.OutcomeDelivered, 5*time.Millisecond)
	outbox.RecordRetry(ctx, "notifications", audit.RetryHandlerError)
	outbox.RecordBacklog(ctx, "notifications", audit.BacklogSnapshot{Backlog: 2, DeadLetters: 1, OldestUndeliveredAge: 3 * time.Second})
	outbox.RecordReplay(ctx, "notifications", "requeued", 1)
	outbox.RecordRetention(ctx, "deleted", 1)
	outbox.RecordListener(ctx, "connected")

	gateway := AgentGatewayMetrics{}
	gateway.SessionEvent(ctx, "acquire", "acquired")
	gateway.SessionEvent(ctx, "evict", "fenced")
	gateway.SessionRenewal(ctx, 1, 0, time.Millisecond, nil)
	gateway.ListenerEvent(ctx, "connected")
	gateway.CommandEvent(ctx, "fallback_poll", "due")
	gateway.CommandDuration(ctx, "ack", "acked", time.Millisecond)
	gateway.CommandBatch(ctx, 2)

	CapabilityMetrics{}.CapabilityOperation(ctx, "finalize_sync", 3, 1, time.Millisecond, nil)
	InventoryMetrics{}.StatusResult(ctx, "generic", "unchanged")
	PlatformResourceMetrics{}.StatusResult(ctx, "TenantNamespace.stacks.inari.io", "changed")
	ObserveAuthorizationRebuild(ctx, "rebuild", time.Millisecond, nil)
	ObserveAuthorizationReconciliation(ctx, "role", time.Millisecond, nil)
	ObserveAuthorizationReconciliation(ctx, "team", time.Millisecond, errors.New("retry"))
	PoolMetrics{}.RecordPoolStats(ctx, db.PoolStats{
		Component: db.ComponentServer, MaxConns: 20, TotalConns: 10,
		AcquiredConns: 4, IdleConns: 6, ConstructingConns: 1,
		AcquireCount: 12, AcquireDuration: 3 * time.Millisecond,
		EmptyAcquireCount: 2, CanceledAcquireCount: 1,
	})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		"inari_outbox_delivery_outcomes_total",
		"inari_outbox_delivery_oldest_age_seconds",
		"inari_outbox_replay_events_total",
		"inari_agent_session_events_total",
		"inari_agent_session_renewal_operations_total",
		"inari_agent_command_duration_seconds",
		"inari_agent_command_delivered_batch_size",
		"inari_capability_operation_duration_seconds",
		"inari_status_reports_total",
		"inari_authz_rebuild_operations_total",
		"inari_authz_reconciliation_last_success_timestamp_seconds",
		"inari_db_pool_max_connections",
		"inari_db_pool_acquired_connections",
		"inari_db_pool_acquire_count",
		"inari_db_pool_acquire_duration_seconds",
		"inari_db_pool_empty_acquires",
		"inari_db_pool_canceled_acquires",
		"component=\"server\"",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q", want)
		}
	}
	for _, forbidden := range []string{"org=", "cluster=", "user=", "command_id=", "inari.nats", "inari_nats", "relay"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("metrics output contains forbidden identifier/legacy text %q", forbidden)
		}
	}
}
