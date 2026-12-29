package metrics

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/go-chi/chi/v5"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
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
	pool := &PoolMetrics{}
	pool.RecordPoolStats(ctx, db.PoolStats{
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
		"inari_db_pool_acquires_total",
		"inari_db_pool_acquire_duration_seconds_total",
		"inari_db_pool_empty_acquires_total",
		"inari_db_pool_canceled_acquires_total",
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

func scrapePoolCounter(t *testing.T, h http.Handler, name string) float64 {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	parser := expfmt.NewTextParser(model.LegacyValidation)
	families, err := parser.TextToMetricFamilies(strings.NewReader(rec.Body.String()))
	if err != nil {
		t.Fatalf("parse scrape: %v", err)
	}
	family := families[name]
	if family == nil {
		t.Fatalf("metric family %s is missing", name)
	}
	if family.GetType().String() != "COUNTER" {
		t.Fatalf("%s type = %s, want COUNTER", name, family.GetType())
	}
	if len(family.Metric) != 1 || family.Metric[0].Counter == nil {
		t.Fatalf("%s does not have one counter sample: %+v", name, family.Metric)
	}
	return family.Metric[0].GetCounter().GetValue()
}

func TestOldDBPoolMetricNamesAreNotEmitted(t *testing.T) {
	h := newTestMetricsHandler(t)
	pool := &PoolMetrics{}
	pool.RecordPoolStats(context.Background(), db.PoolStats{
		Component: db.ComponentServer, AcquireCount: 1, AcquireDuration: time.Second,
		EmptyAcquireCount: 1, CanceledAcquireCount: 1,
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, old := range []string{
		"inari_db_pool_acquire_count",
		"inari_db_pool_acquire_duration_seconds",
		"inari_db_pool_empty_acquires",
		"inari_db_pool_canceled_acquires",
	} {
		if strings.Contains(body, "# HELP "+old+" ") {
			t.Errorf("old DB-pool metric family %s was emitted as a compatibility alias", old)
		}
	}
}

func TestAgentDomainMetricContract(t *testing.T) {
	h := newTestMetricsHandler(t)
	var adapter any = AgentGatewayMetrics{}
	domain, ok := adapter.(interface {
		Registration(context.Context, string, time.Duration, error)
		StreamEstablish(context.Context, time.Duration, error)
	})
	if !ok {
		t.Fatal("AgentGatewayMetrics lacks registration/stream observation methods")
	}
	domain.Registration(context.Background(), "register", 500*time.Millisecond, nil)
	domain.Registration(context.Background(), "redeem", time.Second, connect.NewError(connect.CodeInvalidArgument, "raw credential ref"))
	domain.StreamEstablish(context.Background(), 2*time.Second, nil)
	domain.StreamEstablish(context.Background(), 3*time.Second, connect.NewError(connect.CodeUnavailable, "raw cluster id"))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		"inari_agent_registration_duration_seconds_bucket",
		"inari_agent_registration_events_total",
		"inari_agent_stream_establish_duration_seconds_bucket",
		"inari_agent_stream_establish_events_total",
		`operation="register"`, `operation="redeem"`, `reason="invalid"`,
		`reason="unavailable"`, `result="success"`, `result="error"`, `le="0.5"`, `le="600"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("agent domain scrape missing %q\n%s", want, body)
		}
	}
	for _, forbidden := range []string{"raw credential ref", "raw cluster id", "cluster=", "org=", "token=", "credential_ref="} {
		if strings.Contains(body, forbidden) {
			t.Errorf("agent domain scrape leaked %q", forbidden)
		}
	}
}

func TestPoolMetricsCountersUseDeltasAndResets(t *testing.T) {
	h := newTestMetricsHandler(t)
	pool := &PoolMetrics{}
	ctx := context.Background()
	snapshot := func(acquires int64, duration time.Duration, empty, canceled int64) {
		pool.RecordPoolStats(ctx, db.PoolStats{
			Component: db.ComponentServer, AcquireCount: acquires, AcquireDuration: duration,
			EmptyAcquireCount: empty, CanceledAcquireCount: canceled,
		})
	}
	assertCounters := func(acquires int64, duration float64, empty, canceled int64) {
		t.Helper()
		for name, want := range map[string]float64{
			"inari_db_pool_acquires_total":                 float64(acquires),
			"inari_db_pool_acquire_duration_seconds_total": duration,
			"inari_db_pool_empty_acquires_total":           float64(empty),
			"inari_db_pool_canceled_acquires_total":        float64(canceled),
		} {
			if got := scrapePoolCounter(t, h, name); got != want {
				t.Errorf("%s = %v, want %v", name, got, want)
			}
		}
	}

	snapshot(10, 2*time.Second, 3, 1)
	assertCounters(10, 2, 3, 1)
	snapshot(15, 2500*time.Millisecond, 5, 1)
	assertCounters(15, 2.5, 5, 1)
	snapshot(15, 2500*time.Millisecond, 5, 1)
	assertCounters(15, 2.5, 5, 1)
	// A decreasing pgx snapshot is a source reset: add the new cumulative
	// value once rather than decrementing or discarding it.
	snapshot(4, 750*time.Millisecond, 1, 0)
	assertCounters(19, 3.25, 6, 1)
}

func TestCanonicalMetricContract(t *testing.T) {
	h := newTestMetricsHandler(t)
	adapter := any(AgentGatewayMetrics{})
	domain, ok := adapter.(interface {
		CommandRoundtrip(context.Context, string, string, string, time.Duration)
		Sync(context.Context, string, time.Duration, error)
		OwnershipConvergence(context.Context, time.Duration, error)
	})
	if !ok {
		t.Fatal("AgentGatewayMetrics lacks canonical roundtrip/sync/ownership observation methods")
	}
	ctx := context.Background()
	domain.CommandRoundtrip(ctx, "register_argocd_app", "success", "total", 50*time.Millisecond)
	domain.CommandRoundtrip(ctx, "raw-cluster-command", "raw error", "raw-stage", -time.Second)
	domain.Sync(ctx, "full", time.Second, nil)
	domain.Sync(ctx, "raw-tenant-kind", time.Second, errors.New("private failure"))
	domain.OwnershipConvergence(ctx, 100*time.Millisecond, nil)

	families := scrapeMetricFamilies(t, h)
	for name, wantBuckets := range map[string][]float64{
		"inari_agent_command_roundtrip_duration_seconds":             {0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30, 60},
		"inari_agent_sync_duration_seconds":                          {0.5, 1, 5, 10, 30, 60, 120, 180, 300, 600},
		"inari_agent_session_ownership_convergence_duration_seconds": {0.01, 0.05, 0.1, 0.5, 1, 2, 5, 10, 30, 60, 300},
	} {
		family := families[name]
		if family == nil || family.GetType().String() != "HISTOGRAM" {
			t.Errorf("%s family = %+v, want HISTOGRAM", name, family)
			continue
		}
		if len(family.Metric) == 0 {
			t.Errorf("%s has no observations", name)
			continue
		}
		gotBuckets := family.Metric[0].Histogram.Bucket
		if len(gotBuckets) != len(wantBuckets)+1 || !math.IsInf(gotBuckets[len(gotBuckets)-1].GetUpperBound(), 1) {
			t.Errorf("%s buckets = %+v, want declared finite buckets plus +Inf", name, gotBuckets)
			continue
		}
		for i, want := range wantBuckets {
			if got := gotBuckets[i].GetUpperBound(); got != want {
				t.Errorf("%s bucket %d = %v, want %v", name, i, got, want)
			}
		}
	}
	bodyRecorder := httptest.NewRecorder()
	h.ServeHTTP(bodyRecorder, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := bodyRecorder.Body.String()
	for _, want := range []string{
		`operation="register_argocd_app"`, `result="success"`, `stage="total"`,
		`operation="other"`, `stage="other"`, `sync_kind="full"`, `sync_kind="other"`,
		`scope="gateway"`, `le="0.05"`, `le="600"`, `le="300"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("W3 histogram scrape missing %q", want)
		}
	}
	for _, forbidden := range []string{"raw-cluster-command", "raw error", "raw-stage", "raw-tenant-kind", "private failure", `scope="agent"`} {
		if strings.Contains(body, forbidden) {
			t.Errorf("W3 histogram scrape leaked unbounded value %q", forbidden)
		}
	}
}

func TestOutboxDeliveryLastSuccessOnlyAdvancesForDeliveredRegisteredHandlers(t *testing.T) {
	h := newTestMetricsHandler(t)
	ctx := context.Background()
	outbox := OutboxMetrics{}
	outbox.RecordDelivery(ctx, "notifications", audit.OutcomeDelivered, time.Millisecond)

	families := scrapeMetricFamilies(t, h)
	family := families["inari_outbox_delivery_last_success_timestamp_seconds"]
	if family == nil {
		t.Fatal("last-success timestamp is missing after a durable delivered outcome")
	}
	if got := family.GetType().String(); got != "GAUGE" {
		t.Fatalf("last-success timestamp type = %s, want GAUGE", got)
	}
	if len(family.Metric) != 1 || family.Metric[0].Gauge.GetValue() <= 0 {
		t.Fatalf("last-success timestamp samples = %+v, want one current timestamp", family.Metric)
	}
	applicationLabels := 0
	for _, label := range family.Metric[0].Label {
		if strings.HasPrefix(label.GetName(), "otel_scope_") {
			continue
		}
		applicationLabels++
		if label.GetName() != "handler" || label.GetValue() != "notifications" {
			t.Errorf("last-success application label = %s=%q, want handler=notifications", label.GetName(), label.GetValue())
		}
	}
	if applicationLabels != 1 {
		t.Fatalf("last-success application label count = %d, want one", applicationLabels)
	}

	outbox.RecordDelivery(ctx, "test-only-unregistered", audit.OutcomeDelivered, time.Millisecond)
	outbox.RecordDelivery(ctx, "notifications", audit.OutcomeRetry, time.Millisecond)
	outbox.RecordDelivery(ctx, "notifications", audit.OutcomeDeadLetter, time.Millisecond)
	outbox.RecordRetry(ctx, "notifications", audit.RetryHandlerError)
	families = scrapeMetricFamilies(t, h)
	if got := len(families["inari_outbox_delivery_last_success_timestamp_seconds"].Metric); got != 1 {
		t.Fatalf("last-success series count = %d, want one registered handler", got)
	}
}

func TestOutboxLastSuccessNeverRegressesAndResetsWithProvider(t *testing.T) {
	h := newTestMetricsHandler(t)
	ctx := context.Background()
	recordOutboxLastSuccess(ctx, "notifications", 100)
	recordOutboxLastSuccess(ctx, "notifications", 99)
	var wg sync.WaitGroup
	for timestamp := int64(101); timestamp <= 200; timestamp++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			recordOutboxLastSuccess(ctx, "notifications", timestamp)
		}()
	}
	wg.Wait()
	families := scrapeMetricFamilies(t, h)
	if got := families["inari_outbox_delivery_last_success_timestamp_seconds"].Metric[0].Gauge.GetValue(); got != 200 {
		t.Fatalf("concurrent last-success timestamp = %v, want monotonic maximum 200", got)
	}

	resetHandler := newTestMetricsHandler(t)
	if family := scrapeMetricFamilies(t, resetHandler)["inari_outbox_delivery_last_success_timestamp_seconds"]; family != nil {
		t.Fatalf("provider reset retained last-success samples: %+v", family)
	}
	recordOutboxLastSuccess(ctx, "notifications", 5)
	if got := scrapeMetricFamilies(t, resetHandler)["inari_outbox_delivery_last_success_timestamp_seconds"].Metric[0].Gauge.GetValue(); got != 5 {
		t.Fatalf("fresh provider last-success = %v, want 5", got)
	}
}

func TestSessionGaugesAreAbsentWithoutExplicitServerState(t *testing.T) {
	h := newTestMetricsHandler(t)
	AgentGatewayMetrics{}.SessionEvent(context.Background(), "acquire", "acquired")
	families := scrapeMetricFamilies(t, h)
	for _, name := range []string{"inari_agent_sessions_active", "inari_agent_sessions_local"} {
		if family := families[name]; family != nil {
			t.Errorf("%s emitted without explicit DB-backed server state: %+v", name, family)
		}
	}
}

func TestPoolMetricsConcurrentSnapshotsDoNotDoubleCount(t *testing.T) {
	h := newTestMetricsHandler(t)
	pool := &PoolMetrics{}
	snapshot := db.PoolStats{Component: db.ComponentServer, AcquireCount: 10, AcquireDuration: 2 * time.Second, EmptyAcquireCount: 3, CanceledAcquireCount: 1}
	pool.RecordPoolStats(context.Background(), snapshot)
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pool.RecordPoolStats(context.Background(), snapshot)
		}()
	}
	wg.Wait()
	if got := scrapePoolCounter(t, h, "inari_db_pool_acquires_total"); got != 10 {
		t.Fatalf("concurrent identical snapshots acquires = %v, want 10", got)
	}
}

func TestConcurrentNewAndObserveAuthorizationRebuild(t *testing.T) {
	type newResult struct {
		shutdown func(context.Context) error
		err      error
	}

	start := make(chan struct{})
	result := make(chan newResult, 1)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		_, shutdown, err := New()
		result <- newResult{shutdown: shutdown, err: err}
	}()
	go func() {
		defer wg.Done()
		<-start
		ObserveAuthorizationRebuild(context.Background(), "rebuild", time.Millisecond, nil)
	}()

	close(start)
	wg.Wait()
	created := <-result
	if created.err != nil {
		t.Fatalf("concurrent New: %v", created.err)
	}
	if created.shutdown != nil {
		if err := created.shutdown(context.Background()); err != nil {
			t.Fatalf("concurrent New shutdown: %v", err)
		}
	}
}

func observeRepresentativeRuntimeMetrics(ctx context.Context, sequence int64) {
	outbox := OutboxMetrics{}
	outbox.RecordDelivery(ctx, "notifications", audit.OutcomeDelivered, time.Millisecond)
	outbox.RecordRetry(ctx, "notifications", audit.RetryHandlerError)
	outbox.RecordBacklog(ctx, "notifications", audit.BacklogSnapshot{Backlog: 1, OldestUndeliveredAge: time.Second})
	outbox.RecordReplay(ctx, "notifications", "requeued", 1)
	outbox.RecordRetention(ctx, "deleted", 1)
	outbox.RecordListener(ctx, "connected")

	gateway := AgentGatewayMetrics{}
	gateway.SessionEvent(ctx, "acquire", "acquired")
	gateway.SessionRenewal(ctx, 1, 0, time.Millisecond, nil)
	gateway.ListenerEvent(ctx, "connected")
	gateway.CommandEvent(ctx, "fallback_poll", "due")
	gateway.CommandDuration(ctx, "ack", "acked", time.Millisecond)
	gateway.CommandRoundtrip(ctx, "resync", "success", "total", time.Millisecond)
	gateway.Sync(ctx, "full", time.Millisecond, nil)
	gateway.OwnershipConvergence(ctx, time.Millisecond, nil)
	gateway.CommandBatch(ctx, 1)
	gateway.Registration(ctx, "register", time.Millisecond, nil)
	gateway.StreamEstablish(ctx, time.Millisecond, nil)

	CapabilityMetrics{}.CapabilityOperation(ctx, "finalize_sync", 1, 1, time.Millisecond, nil)
	InventoryMetrics{}.StatusResult(ctx, "generic", "unchanged")
	PlatformResourceMetrics{}.StatusResult(ctx, "TenantNamespace.stacks.inari.io", "changed")
	ObserveAuthorizationRebuild(ctx, "rebuild", time.Millisecond, nil)
	ObserveAuthorizationReconciliation(ctx, "role", time.Millisecond, nil)
	(&PoolMetrics{}).RecordPoolStats(ctx, db.PoolStats{
		Component: db.ComponentServer, MaxConns: 1, TotalConns: 1,
		AcquireCount: sequence, AcquireDuration: time.Duration(sequence) * time.Millisecond,
		EmptyAcquireCount: 1, CanceledAcquireCount: 1,
	})
	RecordCacheOp(ctx, CachePEP, "memory", OpGet, ResultHit)
	RecordInvalidation(ctx, CachePEP)
	ObserveFGACheck(ctx, time.Millisecond, ResultAllowed, false)
}

func TestConcurrentProviderReplacementAndObservations(t *testing.T) {
	routes := chi.NewRouter()
	routes.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	httpHandler := HTTPMiddleware(routes)(routes)

	start := make(chan struct{})
	done := make(chan struct{})
	errCh := make(chan error, 16)
	var observers sync.WaitGroup
	observers.Add(1)
	go func() {
		defer observers.Done()
		<-start
		var sequence int64
		for {
			select {
			case <-done:
				return
			default:
				sequence++
				ctx := context.Background()
				observeRepresentativeRuntimeMetrics(ctx, sequence)
				httpHandler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/healthz", nil))
			}
		}
	}()

	var replacement sync.WaitGroup
	replacement.Add(1)
	go func() {
		defer replacement.Done()
		defer close(done)
		<-start
		var previousShutdown func(context.Context) error
		for range 6 {
			_, shutdown, err := New()
			if err != nil {
				errCh <- err
				continue
			}
			if previousShutdown != nil {
				if err := previousShutdown(context.Background()); err != nil {
					errCh <- err
				}
			}
			previousShutdown = shutdown
		}
		if previousShutdown != nil {
			if err := previousShutdown(context.Background()); err != nil {
				errCh <- err
			}
		}
	}()

	close(start)
	replacement.Wait()
	observers.Wait()
	close(errCh)
	for err := range errCh {
		t.Errorf("concurrent provider lifecycle: %v", err)
	}

	h := newTestMetricsHandler(t)
	observeRepresentativeRuntimeMetrics(context.Background(), 1)
	httpHandler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/healthz", nil))
	families := scrapeMetricFamilies(t, h)
	for _, name := range []string{
		"inari_outbox_delivery_outcomes_total",
		"inari_agent_registration_events_total",
		"inari_capability_operations_total",
		"inari_authz_rebuild_operations_total",
		"inari_db_pool_acquires_total",
		"inari_cache_operations_total",
		"http_server_request_duration_seconds",
	} {
		if family := families[name]; family == nil || len(family.Metric) == 0 {
			t.Errorf("latest provider missing %s after concurrent replacement", name)
		}
	}
}

func TestConcurrentNewInstallations(t *testing.T) {
	type result struct {
		handler  http.Handler
		shutdown func(context.Context) error
		err      error
	}

	const workers = 4
	start := make(chan struct{})
	results := make(chan result, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			<-start
			handler, shutdown, err := New()
			results <- result{handler: handler, shutdown: shutdown, err: err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	var installed []result
	for created := range results {
		if created.err != nil {
			t.Errorf("concurrent New: %v", created.err)
			continue
		}
		installed = append(installed, created)
	}
	latest := newTestMetricsHandler(t)
	ObserveAuthorizationRebuild(context.Background(), "rebuild", time.Millisecond, nil)
	if got := scrapePoolCounter(t, latest, "inari_authz_rebuild_operations_total"); got != 1 {
		t.Errorf("latest provider rebuild count = %v, want 1", got)
	}
	for i, created := range installed {
		families := scrapeMetricFamilies(t, created.handler)
		if family := families["inari_authz_rebuild_operations_total"]; family != nil {
			t.Errorf("old provider %d received a post-replacement observation: %+v", i, family)
		}
		if err := created.shutdown(context.Background()); err != nil {
			t.Errorf("old provider %d shutdown: %v", i, err)
		}
	}
}

func TestObservationsAfterProviderResetUseLatestGeneration(t *testing.T) {
	oldHandler := newTestMetricsHandler(t)
	ObserveAuthorizationRebuild(context.Background(), "rebuild", time.Millisecond, nil)
	if got := scrapePoolCounter(t, oldHandler, "inari_authz_rebuild_operations_total"); got != 1 {
		t.Fatalf("old provider rebuild count = %v, want 1", got)
	}

	newHandler := newTestMetricsHandler(t)
	ObserveAuthorizationRebuild(context.Background(), "rebuild", time.Millisecond, nil)
	if got := scrapePoolCounter(t, oldHandler, "inari_authz_rebuild_operations_total"); got != 1 {
		t.Errorf("old provider received a post-reset observation; count = %v, want 1", got)
	}
	if got := scrapePoolCounter(t, newHandler, "inari_authz_rebuild_operations_total"); got != 1 {
		t.Errorf("new provider rebuild count = %v, want 1", got)
	}
}

func requireSingleGaugeValue(t *testing.T, handler http.Handler, name string, want float64) {
	t.Helper()
	family := scrapeMetricFamilies(t, handler)[name]
	if family == nil || len(family.Metric) != 1 || family.Metric[0].Gauge == nil {
		t.Fatalf("%s = %+v, want one gauge sample", name, family)
	}
	if got := family.Metric[0].Gauge.GetValue(); got != want {
		t.Errorf("%s = %v, want %v", name, got, want)
	}
}

func requireSingleHistogramCount(t *testing.T, handler http.Handler, name string, want uint64) {
	t.Helper()
	family := scrapeMetricFamilies(t, handler)[name]
	if family == nil || len(family.Metric) != 1 || family.Metric[0].Histogram == nil {
		t.Fatalf("%s = %+v, want one histogram sample", name, family)
	}
	if got := family.Metric[0].Histogram.GetSampleCount(); got != want {
		t.Errorf("%s count = %d, want %d", name, got, want)
	}
}

func TestProviderResetKeepsSessionCallbacksInTheirGeneration(t *testing.T) {
	oldState := &AgentSessionMetricsState{}
	oldState.PublishLocal(1)
	oldState.PublishGlobal(2, true)
	oldHandler, oldShutdown, err := New(Config{AgentSessions: oldState})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if oldShutdown != nil {
			_ = oldShutdown(context.Background())
		}
	}()
	requireSingleGaugeValue(t, oldHandler, "inari_agent_sessions_local", 1)
	requireSingleGaugeValue(t, oldHandler, "inari_agent_sessions_active", 2)

	newState := &AgentSessionMetricsState{}
	newState.PublishLocal(10)
	newState.PublishGlobal(20, true)
	newHandler, newShutdown, err := New(Config{AgentSessions: newState})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = newShutdown(context.Background()) }()
	requireSingleGaugeValue(t, newHandler, "inari_agent_sessions_local", 10)
	requireSingleGaugeValue(t, newHandler, "inari_agent_sessions_active", 20)

	oldState.PublishLocal(3)
	oldState.PublishGlobal(4, true)
	requireSingleGaugeValue(t, oldHandler, "inari_agent_sessions_local", 3)
	requireSingleGaugeValue(t, oldHandler, "inari_agent_sessions_active", 4)
	requireSingleGaugeValue(t, newHandler, "inari_agent_sessions_local", 10)
	requireSingleGaugeValue(t, newHandler, "inari_agent_sessions_active", 20)

	if err := oldShutdown(context.Background()); err != nil {
		t.Fatalf("old provider shutdown: %v", err)
	}
	oldShutdown = nil
	newState.PublishLocal(11)
	newState.PublishGlobal(21, true)
	requireSingleGaugeValue(t, newHandler, "inari_agent_sessions_local", 11)
	requireSingleGaugeValue(t, newHandler, "inari_agent_sessions_active", 21)
}

func TestProviderResetKeepsHTTPRequestInItsStartingGeneration(t *testing.T) {
	oldHandler := newTestMetricsHandler(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	var enteredOnce sync.Once
	routes := chi.NewRouter()
	routes.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		enteredOnce.Do(func() { close(entered) })
		<-release
		w.WriteHeader(http.StatusNoContent)
	})
	handler := HTTPMiddleware(routes)(routes)
	requestDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		requestDone <- recorder
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP request did not enter the application handler")
	}

	type result struct {
		handler  http.Handler
		shutdown func(context.Context) error
		err      error
	}
	installed := make(chan result, 1)
	go func() {
		newHandler, shutdown, err := New()
		installed <- result{handler: newHandler, shutdown: shutdown, err: err}
	}()
	var replacement result
	select {
	case replacement = <-installed:
	case <-time.After(2 * time.Second):
		t.Fatal("provider replacement blocked behind application HTTP work")
	}
	if replacement.err != nil {
		t.Fatalf("replacement New: %v", replacement.err)
	}
	defer func() { _ = replacement.shutdown(context.Background()) }()

	close(release)
	select {
	case <-requestDone:
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP request did not finish")
	}
	requireSingleGaugeValue(t, oldHandler, "http_server_active_requests", 0)
	requireSingleHistogramCount(t, oldHandler, "http_server_request_duration_seconds", 1)
	families := scrapeMetricFamilies(t, replacement.handler)
	for _, name := range []string{"http_server_active_requests", "http_server_request_duration_seconds"} {
		if family := families[name]; family != nil {
			t.Errorf("replacement provider received the old request's %s: %+v", name, family)
		}
	}

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	requireSingleGaugeValue(t, replacement.handler, "http_server_active_requests", 0)
	requireSingleHistogramCount(t, replacement.handler, "http_server_request_duration_seconds", 1)
}
