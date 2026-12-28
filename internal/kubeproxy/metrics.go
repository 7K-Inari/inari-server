package kubeproxy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect/v2"
	tunnelv2connect "github.com/7K-Inari/inari-api/gen/go/inari/tunnel/v2/tunnelv2connect"
	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	controlmetrics "github.com/7K-Inari/inari-server/internal/metrics"
)

const (
	kubeproxyProxyRoute  = "/api/v1/tenants/{org}/clusters/{id}/proxy"
	kubeproxyTunnelRoute = tunnelv2connect.TunnelServiceConnectProcedure
)

// Metrics owns the canonical kubeproxy instruments and the actual process-local
// connection count. Lifecycle counters are never used to derive current state.
type Metrics struct {
	requestDuration   metric.Float64Histogram
	openDuration      metric.Float64Histogram
	connectionsActive metric.Int64ObservableGauge
	connectionEvents  metric.Int64Counter
	relayedBytes      metric.Int64Counter
	sessionsActive    metric.Int64ObservableGauge
	sessionEvents     metric.Int64Counter
	heartbeatFailures metric.Int64Counter

	liveConnections atomic.Int64
	registration    metric.Registration
}

// NewMetrics constructs kubeproxy telemetry after the service MeterProvider is
// installed. The session registry and connMux are the authoritative state source.
func NewMetrics(sessions *SessionRegistry) (*Metrics, error) {
	return newMetrics(otel.Meter("github.com/7K-Inari/inari-server/internal/kubeproxy"), sessions)
}

func newMetrics(meter metric.Meter, sessions *SessionRegistry) (*Metrics, error) {
	m := &Metrics{}
	var err error
	if m.requestDuration, err = meter.Float64Histogram("inari.kubeproxy.request.duration",
		metric.WithDescription("Kubeproxy request duration with normalized route and result; never a raw kubectl path."),
		metric.WithUnit("s")); err != nil {
		return nil, fmt.Errorf("kubeproxy metrics: request duration: %w", err)
	}
	if m.openDuration, err = meter.Float64Histogram("inari.kubeproxy.connection.open.duration",
		metric.WithDescription("Kubectl connection open duration by result and bounded reason."),
		metric.WithUnit("s")); err != nil {
		return nil, fmt.Errorf("kubeproxy metrics: open duration: %w", err)
	}
	if m.connectionsActive, err = meter.Int64ObservableGauge("inari.kubeproxy.connections.active",
		metric.WithDescription("Current active kubectl connections independent of lifecycle event counters."),
		metric.WithUnit("1")); err != nil {
		return nil, fmt.Errorf("kubeproxy metrics: active connections: %w", err)
	}
	if m.connectionEvents, err = meter.Int64Counter("inari.kubeproxy.connection.events",
		metric.WithDescription("Kubectl connection lifecycle events by bounded event, result, and reason."),
		metric.WithUnit("1")); err != nil {
		return nil, fmt.Errorf("kubeproxy metrics: connection events: %w", err)
	}
	if m.relayedBytes, err = meter.Int64Counter("inari.kubeproxy.relayed.bytes",
		metric.WithDescription("Cumulative successful kubectl relayed bytes by direction."),
		metric.WithUnit("By")); err != nil {
		return nil, fmt.Errorf("kubeproxy metrics: relayed bytes: %w", err)
	}
	if m.sessionsActive, err = meter.Int64ObservableGauge("inari.kubeproxy.tunnel.sessions.active",
		metric.WithDescription("Current kubeproxy tunnel sessions independent of session lifecycle events."),
		metric.WithUnit("1")); err != nil {
		return nil, fmt.Errorf("kubeproxy metrics: active sessions: %w", err)
	}
	if m.sessionEvents, err = meter.Int64Counter("inari.kubeproxy.tunnel.session.events",
		metric.WithDescription("Tunnel session register/unregister lifecycle events by result."),
		metric.WithUnit("1")); err != nil {
		return nil, fmt.Errorf("kubeproxy metrics: session events: %w", err)
	}
	if m.heartbeatFailures, err = meter.Int64Counter("inari.kubeproxy.tunnel.heartbeat.failures",
		metric.WithDescription("Tunnel heartbeat failures by bounded reason."),
		metric.WithUnit("1")); err != nil {
		return nil, fmt.Errorf("kubeproxy metrics: heartbeat failures: %w", err)
	}
	if sessions != nil {
		sessions.attachMetrics(m)
		m.registration, err = meter.RegisterCallback(func(_ context.Context, observer metric.Observer) error {
			observer.ObserveInt64(m.sessionsActive, int64(sessions.len()))
			observer.ObserveInt64(m.connectionsActive, m.liveConnections.Load())
			return nil
		}, m.sessionsActive, m.connectionsActive)
		if err != nil {
			return nil, fmt.Errorf("kubeproxy metrics: current-state callback: %w", err)
		}
	}
	return m, nil
}

// Close releases observable registrations before provider shutdown.
func (m *Metrics) Close() error {
	if m == nil || m.registration == nil {
		return nil
	}
	err := m.registration.Unregister()
	m.registration = nil
	return err
}

type connectObservationKey struct{}

type connectObservation struct {
	mu           sync.Mutex
	err          error
	proxyOutcome *requestOutcome
}

func (o *connectObservation) set(err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.err = err
}

func (o *connectObservation) outcome() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.err
}

func (o *connectObservation) setProxyOutcome(outcome requestOutcome) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.proxyOutcome = &outcome
}

func (o *connectObservation) terminalProxyOutcome() (requestOutcome, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.proxyOutcome == nil {
		return requestOutcome{}, false
	}
	return *o.proxyOutcome, true
}

// connectResultInterceptor captures the terminal typed outcome. The outer HTTP
// observer owns the instruments, so streaming RPCs are never double counted.
func connectResultInterceptor() connect.ServerInterceptor {
	return func(next connect.ServerFunc) connect.ServerFunc {
		return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) (returnErr error) {
			observation, _ := ctx.Value(connectObservationKey{}).(*connectObservation)
			defer func() {
				if recovered := recover(); recovered != nil {
					if observation != nil {
						observation.set(connect.NewError(connect.CodeInternal, "internal"))
					}
					panic(recovered)
				}
				if observation != nil {
					observation.set(returnErr)
				}
			}()
			return next(ctx, spec, stream)
		}
	}
}

type requestOutcome struct {
	result    string
	errorType string
}

func outcomeFromKubeproxyConnectError(err error) (requestOutcome, bool) {
	if err == nil {
		return requestOutcome{}, false
	}
	switch connect.CodeOf(err) {
	case connect.CodeCanceled:
		return requestOutcome{result: "error", errorType: "canceled"}, true
	case connect.CodeDeadlineExceeded:
		return requestOutcome{result: "error", errorType: "deadline_exceeded"}, true
	case connect.CodeUnavailable:
		return requestOutcome{result: "error", errorType: "unavailable"}, true
	case connect.CodeInternal, connect.CodeDataLoss:
		return requestOutcome{result: "error", errorType: "internal"}, true
	case connect.CodeInvalidArgument, connect.CodeOutOfRange, connect.CodeUnauthenticated,
		connect.CodePermissionDenied, connect.CodeNotFound, connect.CodeAlreadyExists,
		connect.CodeAborted, connect.CodeFailedPrecondition, connect.CodeResourceExhausted:
		return requestOutcome{result: "error", errorType: "none"}, true
	default:
		return requestOutcome{result: "error", errorType: "other"}, true
	}
}

func classifyKubeproxyOutcome(status int, observation *connectObservation, ctxErr error) requestOutcome {
	if errors.Is(ctxErr, context.Canceled) {
		return requestOutcome{result: "error", errorType: "canceled"}
	}
	if errors.Is(ctxErr, context.DeadlineExceeded) {
		return requestOutcome{result: "error", errorType: "deadline_exceeded"}
	}
	if observation != nil {
		if outcome, ok := observation.terminalProxyOutcome(); ok {
			return outcome
		}
		if outcome, ok := outcomeFromKubeproxyConnectError(observation.outcome()); ok {
			return outcome
		}
	}
	switch {
	case status >= 500:
		errorType := "other"
		switch status {
		case http.StatusInternalServerError:
			errorType = "internal"
		case http.StatusBadGateway, http.StatusServiceUnavailable:
			errorType = "unavailable"
		case http.StatusGatewayTimeout:
			errorType = "timeout"
		}
		return requestOutcome{result: "error", errorType: errorType}
	case status >= 400:
		return requestOutcome{result: "error", errorType: "none"}
	default:
		return requestOutcome{result: "success", errorType: "none"}
	}
}

func kubeproxyRequestRoute(routes chi.Routes, method, path string) string {
	pattern := routes.Find(chi.NewRouteContext(), method, path)
	if pattern == "" {
		for _, candidate := range []string{
			http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch,
			http.MethodDelete, http.MethodOptions, http.MethodHead,
		} {
			if candidate == method {
				continue
			}
			if pattern = routes.Find(chi.NewRouteContext(), candidate, path); pattern != "" {
				break
			}
		}
	}
	if path == kubeproxyTunnelRoute {
		return kubeproxyTunnelRoute
	}
	if pattern == kubeproxyProxyRoute || pattern == kubeproxyProxyRoute+"/*" {
		return kubeproxyProxyRoute
	}
	return "other"
}

func requestMetricsMiddleware(routes chi.Routes, telemetry *Metrics) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			started := time.Now()
			method := controlmetrics.NormalizeMethod(r.Method)
			route := kubeproxyRequestRoute(routes, r.Method, r.URL.Path)
			observation := &connectObservation{}
			r = r.WithContext(context.WithValue(r.Context(), connectObservationKey{}, observation))
			ww := chimw.NewWrapResponseWriter(w, r.ProtoMajor)
			defer func() {
				status := ww.Status()
				if status == 0 {
					status = http.StatusOK
				}
				outcome := classifyKubeproxyOutcome(status, observation, r.Context().Err())
				telemetry.observeRequest(context.Background(), method, route, outcome.result, outcome.errorType, time.Since(started))
			}()
			next.ServeHTTP(ww, r)
		})
	}
}

func kubeproxyConnectionOutcome(reason string) (string, string) {
	switch reason {
	case "", CloseReasonDone:
		return "success", "none"
	case CloseReasonByteCapExceeded:
		return "error", "byte_cap_exceeded"
	case CloseReasonMaxLifetime:
		return "error", "max_lifetime"
	case "shutdown":
		return "error", "shutdown"
	case "client_read_failed", "recv_error":
		return "error", "recv_error"
	case "client_write_failed", "send_error":
		return "error", "send_error"
	default:
		return "error", "other"
	}
}

func kubeproxyTerminalRequestOutcome(reason string) (requestOutcome, bool) {
	result, normalizedReason := kubeproxyConnectionOutcome(reason)
	if result != "error" {
		return requestOutcome{}, false
	}
	errorType := "other"
	switch normalizedReason {
	case "max_lifetime":
		errorType = "deadline_exceeded"
	case "shutdown", "recv_error", "send_error":
		errorType = "unavailable"
	}
	return requestOutcome{result: "error", errorType: errorType}, true
}

func kubeproxyOpenFailureReason(ctx context.Context, conn *proxyConn, err error) string {
	if errors.Is(err, errProxyRequestCanceled) {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "max_lifetime"
		}
		return "other"
	}
	if errors.Is(err, errTunnelOpenTimeout) {
		return "other"
	}
	switch conn.CloseReason() {
	case "shutdown":
		return "shutdown"
	case CloseReasonMaxLifetime:
		return "max_lifetime"
	case CloseReasonTunnelClosed:
		return "recv_error"
	default:
		return "other"
	}
}

func normalizeKubeproxyResult(result string) string {
	if result == "success" {
		return "success"
	}
	return "error"
}

func normalizeKubeproxyErrorType(value string) string {
	switch value {
	case "none", "internal", "deadline_exceeded", "unavailable", "timeout", "canceled", "other":
		return value
	default:
		return "other"
	}
}

func normalizeKubeproxyReason(value string) string {
	switch value {
	case "none", "byte_cap_exceeded", "no_tunnel", "max_lifetime", "shutdown", "recv_error", "send_error", "other":
		return value
	default:
		return "other"
	}
}

func normalizeKubeproxyRoute(route string) string {
	switch route {
	case kubeproxyProxyRoute, kubeproxyTunnelRoute:
		return route
	default:
		return "other"
	}
}

func (m *Metrics) observeRequest(ctx context.Context, method, route, result, errorType string, duration time.Duration) {
	if m == nil || m.requestDuration == nil {
		return
	}
	if duration < 0 {
		duration = 0
	}
	m.requestDuration.Record(ctx, duration.Seconds(), metric.WithAttributes(
		attribute.String("http.request.method", controlmetrics.NormalizeMethod(method)),
		attribute.String("http.route", normalizeKubeproxyRoute(route)),
		attribute.String("result", normalizeKubeproxyResult(result)),
		attribute.String("error.type", normalizeKubeproxyErrorType(errorType)),
	))
}

func (m *Metrics) observeOpen(ctx context.Context, result, reason string, duration time.Duration) {
	if m == nil || m.openDuration == nil {
		return
	}
	if duration < 0 {
		duration = 0
	}
	m.openDuration.Record(ctx, duration.Seconds(), metric.WithAttributes(
		attribute.String("result", normalizeKubeproxyResult(result)),
		attribute.String("reason", normalizeKubeproxyReason(reason)),
	))
}

func (m *Metrics) recordConnectionEvent(ctx context.Context, event, result, reason string) {
	if m == nil || m.connectionEvents == nil {
		return
	}
	switch event {
	case "open", "close", "byte_cap_exceeded", "no_tunnel":
	default:
		return
	}
	m.connectionEvents.Add(ctx, 1, metric.WithAttributes(
		attribute.String("event", event),
		attribute.String("result", normalizeKubeproxyResult(result)),
		attribute.String("reason", normalizeKubeproxyReason(reason)),
	))
}

func (m *Metrics) recordRelayedBytes(ctx context.Context, direction string, count int) {
	if m == nil || m.relayedBytes == nil || count <= 0 || (direction != "upstream" && direction != "downstream") {
		return
	}
	m.relayedBytes.Add(ctx, int64(count), metric.WithAttributes(attribute.String("direction", direction)))
}

func (m *Metrics) recordSessionEvent(ctx context.Context, event, result string) {
	if m == nil || m.sessionEvents == nil || (event != "register" && event != "unregister") {
		return
	}
	m.sessionEvents.Add(ctx, 1, metric.WithAttributes(
		attribute.String("event", event),
		attribute.String("result", normalizeKubeproxyResult(result)),
	))
}

func (m *Metrics) recordHeartbeatFailure(ctx context.Context, reason string) {
	if m == nil || m.heartbeatFailures == nil {
		return
	}
	switch reason {
	case "timeout", "write_failed", "session_closed", "other":
	default:
		reason = "other"
	}
	m.heartbeatFailures.Add(ctx, 1, metric.WithAttributes(attribute.String("reason", reason)))
}
