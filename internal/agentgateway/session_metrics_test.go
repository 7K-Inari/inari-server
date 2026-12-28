package agentgateway

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	servermetrics "github.com/7K-Inari/inari-server/internal/metrics"
)

type sessionRecordingMetrics struct {
	recordingGatewayMetrics
	mu           sync.Mutex
	global       int64
	globalValid  bool
	globalWrites int
	localWrites  []int
	ownership    []streamObservation
	roundtrips   []roundtripObservation
	syncs        []syncObservation
}

func (m *sessionRecordingMetrics) GlobalSessions(_ context.Context, count int64, valid bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.global = count
	m.globalValid = valid
	m.globalWrites++
}

func (m *sessionRecordingMetrics) LocalSessions(_ context.Context, count int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.localWrites = append(m.localWrites, count)
}

func (m *sessionRecordingMetrics) localSnapshot() []int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]int(nil), m.localWrites...)
}

func (m *sessionRecordingMetrics) OwnershipConvergence(_ context.Context, duration time.Duration, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ownership = append(m.ownership, streamObservation{duration: duration, err: err})
}

func (m *sessionRecordingMetrics) ownershipSnapshot() []streamObservation {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]streamObservation(nil), m.ownership...)
}

func waitForOwnershipObservations(t *testing.T, metrics *sessionRecordingMetrics, count int) []streamObservation {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		observations := metrics.ownershipSnapshot()
		if len(observations) >= count {
			return observations
		}
		if time.Now().After(deadline) {
			t.Fatalf("ownership observations = %d, want at least %d", len(observations), count)
		}
		time.Sleep(time.Millisecond)
	}
}

type liveCountSessionStore struct {
	sessionStore
	count atomic.Int64
	err   error
	calls atomic.Int64
}

func (s *liveCountSessionStore) CountLive(context.Context) (int64, error) {
	s.calls.Add(1)
	return s.count.Load(), s.err
}

func TestSessionMetricsPollPublishesOnlyCurrentValidDBSnapshots(t *testing.T) {
	store := &liveCountSessionStore{}
	store.count.Store(4)
	metrics := &sessionRecordingMetrics{}
	gateway := &Gateway{sessionStore: store, metrics: metrics}
	poll, ok := any(gateway).(interface{ pollSessionMetrics(context.Context) })
	if !ok {
		t.Fatal("Gateway lacks its single DB-backed session metrics poll")
	}

	poll.pollSessionMetrics(context.Background())
	if store.calls.Load() != 1 || !metrics.globalValid || metrics.global != 4 || metrics.globalWrites != 1 {
		t.Fatalf("successful poll: calls=%d global=%d valid=%v writes=%d", store.calls.Load(), metrics.global, metrics.globalValid, metrics.globalWrites)
	}

	store.count.Store(1)
	poll.pollSessionMetrics(context.Background())
	if !metrics.globalValid || metrics.global != 1 {
		t.Fatalf("fresh DB replacement was not published: global=%d valid=%v", metrics.global, metrics.globalValid)
	}
	store.err = errors.New("database unavailable")
	poll.pollSessionMetrics(context.Background())
	if metrics.globalValid {
		t.Fatal("failed DB poll left the stale global snapshot valid")
	}
	if store.calls.Load() != 3 {
		t.Fatalf("poll calls = %d, want one per explicit poll", store.calls.Load())
	}
	store.err = nil
	store.count.Store(2)
	poll.pollSessionMetrics(context.Background())
	if !metrics.globalValid || metrics.global != 2 {
		t.Fatalf("recovery poll: global=%d valid=%v, want 2/true", metrics.global, metrics.globalValid)
	}
}

func TestLocalSessionSnapshotsUseExactRegistryLength(t *testing.T) {
	metrics := &sessionRecordingMetrics{}
	gateway := &Gateway{metrics: metrics}
	first := gateway.registerSession("cluster:a", func() {})
	second := gateway.registerSession("cluster:b", func() {})
	gateway.unregisterSession("cluster:a", first)
	gateway.unregisterSession("cluster:b", second)

	if got, want := metrics.localSnapshot(), []int{1, 2, 1, 0}; !equalInts(got, want) {
		t.Fatalf("local snapshots = %v, want %v", got, want)
	}
}

func setLeaseCreatedAt(t *testing.T, lease *agentSession, value time.Time) {
	t.Helper()
	field := reflect.ValueOf(lease).Elem().FieldByName("CreatedAt")
	if !field.IsValid() || !field.CanSet() {
		t.Fatal("agentSession lacks created_at lease timing")
	}
	field.Set(reflect.ValueOf(value))
}

func TestSamePodOwnershipConvergenceEndsAtActualEviction(t *testing.T) {
	metrics := &sessionRecordingMetrics{}
	gateway := &Gateway{metrics: metrics}
	registrar, ok := any(gateway).(interface {
		registerAdmittedSession(string, *agentSession, context.CancelFunc) *sessionHandle
	})
	if !ok {
		t.Fatal("Gateway lacks lease-aware session registration")
	}
	started := time.Now().Add(-100 * time.Millisecond)
	firstLease := &agentSession{
		ClusterID: "cluster:a", SessionID: "00000000-0000-0000-0000-000000000001",
		ExpiresAt: started.Add(time.Minute),
	}
	setLeaseCreatedAt(t, firstLease, started.Add(-time.Second))
	first := registrar.registerAdmittedSession("cluster:a", firstLease, func() {})
	replacementStarted := time.Now().Add(-50 * time.Millisecond)
	replacementLease := &agentSession{
		ClusterID: "cluster:a", SessionID: "00000000-0000-0000-0000-000000000002",
		ExpiresAt: time.Now().Add(time.Minute),
	}
	setLeaseCreatedAt(t, replacementLease, replacementStarted)
	registrar.registerAdmittedSession("cluster:a", replacementLease, func() {})
	select {
	case <-first.done:
	default:
		t.Fatal("replacement did not evict the stale handle")
	}
	observations := waitForOwnershipObservations(t, metrics, 1)
	if len(observations) != 1 {
		t.Fatalf("ownership observations = %d, want exactly one replacement", len(observations))
	}
	observation := observations[0]
	if observation.err != nil || observation.duration < 40*time.Millisecond {
		t.Fatalf("ownership observation = %+v, want success from replacement created_at", observation)
	}
	gateway.evictSession(first, "shutdown")
	if got := len(metrics.ownershipSnapshot()); got != 1 {
		t.Fatalf("duplicate/late eviction emitted another ownership sample: %d", got)
	}
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestRenewalOwnershipUsesOneBatchAndSkipsUnprovableTiming(t *testing.T) {
	for _, tc := range []struct {
		name      string
		batchErr  error
		wantCount int
	}{
		{name: "replacement timestamp", wantCount: 1},
		{name: "lookup error", batchErr: errors.New("lookup failed"), wantCount: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &recordingRenewStore{batchErr: tc.batchErr}
			metrics := &sessionRecordingMetrics{}
			gateway := &Gateway{sessionStore: store, metrics: metrics, cfg: Config{InstanceID: "pod-a", SessionTTL: time.Minute}}
			stale := gateway.registerAdmittedSession("cluster:a", &agentSession{
				ClusterID: "cluster:a", SessionID: "00000000-0000-0000-0000-000000000001",
				CreatedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(-time.Second),
			}, func() {})
			renewed := gateway.registerAdmittedSession("cluster:b", &agentSession{
				ClusterID: "cluster:b", SessionID: "00000000-0000-0000-0000-000000000002",
				CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute),
			}, func() {})
			store.renewed = []agentSession{{SessionID: renewed.id}}
			replacementStarted := time.Now().Add(-75 * time.Millisecond)
			store.current = map[string]agentSession{"cluster:a": {
				ClusterID: "cluster:a", SessionID: "00000000-0000-0000-0000-000000000003", CreatedAt: replacementStarted,
			}}
			gateway.renewSessions(context.Background())
			if store.batchCalls != 1 {
				t.Fatalf("CurrentBatch calls = %d, want one for all lost handles", store.batchCalls)
			}
			select {
			case <-stale.done:
			default:
				t.Fatal("lost generation was not evicted")
			}
			if len(metrics.ownership) != tc.wantCount {
				t.Fatalf("ownership observations = %d, want %d", len(metrics.ownership), tc.wantCount)
			}
			if tc.wantCount == 1 && (metrics.ownership[0].err != nil || metrics.ownership[0].duration < 50*time.Millisecond) {
				t.Fatalf("renewal ownership observation = %+v", metrics.ownership[0])
			}
		})
	}
}

func TestRenewalOwnershipUsesLatestLeaseExpiry(t *testing.T) {
	store := &recordingRenewStore{}
	metrics := &sessionRecordingMetrics{}
	gateway := &Gateway{sessionStore: store, metrics: metrics, cfg: Config{InstanceID: "pod-a", SessionTTL: time.Minute}}
	now := time.Now()
	handle := gateway.registerAdmittedSession("cluster:a", &agentSession{
		ClusterID: "cluster:a", SessionID: "00000000-0000-0000-0000-000000000001",
		CreatedAt: now.Add(-25 * time.Hour), ExpiresAt: now.Add(-24 * time.Hour),
	}, func() {})
	store.renewed = []agentSession{{
		ClusterID: handle.clusterID, SessionID: handle.id, CreatedAt: now.Add(-25 * time.Hour), ExpiresAt: now.Add(-20 * time.Millisecond),
	}}
	gateway.renewSessions(context.Background())
	select {
	case <-handle.done:
		t.Fatal("successfully renewed generation was evicted")
	default:
	}

	store.renewed = nil
	gateway.renewSessions(context.Background())
	observations := waitForOwnershipObservations(t, metrics, 1)
	if len(observations) != 1 || observations[0].err != nil {
		t.Fatalf("expiry ownership observations = %+v, want one success", observations)
	}
	if observations[0].duration <= 0 || observations[0].duration >= time.Hour {
		t.Fatalf("expiry ownership duration = %s, want latest renewed lease expiry rather than initial 24h-old expiry", observations[0].duration)
	}
}

type currentOnlySessionStore struct {
	sessionStore
	current *agentSession
}

func (s *currentOnlySessionStore) Current(context.Context, string) (*agentSession, error) {
	return s.current, nil
}

func TestNotificationOwnershipUsesCurrentLeaseWithoutStoreSideCache(t *testing.T) {
	replacementStarted := time.Now().Add(-50 * time.Millisecond)
	store := &currentOnlySessionStore{current: &agentSession{
		ClusterID: "cluster:a", SessionID: "00000000-0000-0000-0000-000000000002", CreatedAt: replacementStarted,
	}}
	metrics := &sessionRecordingMetrics{}
	gateway := &Gateway{sessionStore: store, metrics: metrics}
	local := gateway.registerAdmittedSession("cluster:a", &agentSession{
		ClusterID: "cluster:a", SessionID: "00000000-0000-0000-0000-000000000001",
		CreatedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Minute),
	}, func() {})
	gateway.handleSessionNotification(context.Background(), fmt.Sprintf(
		`{"clusterId":"cluster:a","sessionId":%q,"ownerInstance":"pod-b"}`, store.current.SessionID))
	select {
	case <-local.done:
	default:
		t.Fatal("notification did not evict the stale local generation")
	}
	observations := waitForOwnershipObservations(t, metrics, 1)
	if len(observations) != 1 || observations[0].err != nil || observations[0].duration < 40*time.Millisecond {
		t.Fatalf("notification ownership observations = %+v, want replacement-created-at convergence", observations)
	}
}

type blockingLiveCountStore struct {
	sessionStore
	calls   atomic.Int64
	active  atomic.Int64
	maxSeen atomic.Int64
	entered chan struct{}
}

func (s *blockingLiveCountStore) CountLive(ctx context.Context) (int64, error) {
	s.calls.Add(1)
	active := s.active.Add(1)
	defer s.active.Add(-1)
	for {
		maximum := s.maxSeen.Load()
		if active <= maximum || s.maxSeen.CompareAndSwap(maximum, active) {
			break
		}
	}
	s.entered <- struct{}{}
	<-ctx.Done()
	return 0, ctx.Err()
}

func TestSessionMetricsLoopIsSerialBoundedAndStops(t *testing.T) {
	store := &blockingLiveCountStore{entered: make(chan struct{}, 8)}
	metrics := &sessionRecordingMetrics{}
	cfg := (&Config{SessionMetricsInterval: 5 * time.Millisecond, SessionMetricsTimeout: 15 * time.Millisecond}).withDefaults()
	gateway := &Gateway{sessionStore: store, metrics: metrics, cfg: cfg}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		gateway.sessionMetricsLoop(ctx)
		close(done)
	}()
	for range 3 {
		select {
		case <-store.entered:
		case <-time.After(time.Second):
			t.Fatal("serial poll did not start")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("session metrics loop did not stop with its context")
	}
	if got := store.maxSeen.Load(); got != 1 {
		t.Fatalf("maximum concurrent CountLive calls = %d, want 1", got)
	}
	if store.calls.Load() < 3 {
		t.Fatalf("CountLive calls = %d, want at least 3 bounded polls", store.calls.Load())
	}
	if metrics.globalValid {
		t.Fatal("timed-out DB poll left global state valid")
	}
	defaults := (&Config{}).withDefaults()
	if defaults.SessionMetricsInterval != 15*time.Second || defaults.SessionMetricsTimeout != 5*time.Second {
		t.Fatalf("production poll defaults = %s/%s, want 15s/5s", defaults.SessionMetricsInterval, defaults.SessionMetricsTimeout)
	}
}

func TestScrapesReadAtomicSnapshotsWithoutQueryingSessionStore(t *testing.T) {
	state := &servermetrics.AgentSessionMetricsState{}
	handler, shutdown, err := servermetrics.New(servermetrics.Config{AgentSessions: state})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := shutdown(context.Background()); err != nil {
			t.Errorf("metrics shutdown: %v", err)
		}
	}()
	store := &liveCountSessionStore{}
	store.count.Store(9)
	gateway := (&Gateway{sessionStore: store}).WithMetrics(servermetrics.NewAgentGatewayMetrics(state))
	gateway.pollSessionMetrics(context.Background())
	gateway.registerSession("cluster:a", func() {})

	for range 3 {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		body := recorder.Body.String()
		if !strings.Contains(body, "inari_agent_sessions_active") || !strings.Contains(body, "inari_agent_sessions_local") {
			t.Fatalf("session snapshots missing from scrape:\n%s", body)
		}
	}
	if got := store.calls.Load(); got != 1 {
		t.Fatalf("CountLive calls after explicit poll and three scrapes = %d, want 1", got)
	}
}
