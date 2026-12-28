package metrics

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"connectrpc.com/connect/v2"
	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

var (
	httpRequestDuration metric.Float64Histogram
	httpActiveRequests  metric.Int64UpDownCounter
)

// initializeHTTPInstruments requires instrumentsMu to be held for writing.
func initializeHTTPInstruments() {
	httpRequestDuration, _ = meter.Float64Histogram("http.server.request.duration",
		metric.WithDescription("Server-observed HTTP request duration with normalized route and central result taxonomy."),
		metric.WithUnit("s"))
	httpActiveRequests, _ = meter.Int64UpDownCounter("http.server.active_requests",
		metric.WithDescription("Current in-flight HTTP requests by bounded method and normalized route."),
		metric.WithUnit("1"))
}

type connectObservationKey struct{}

type connectObservation struct {
	mu  sync.Mutex
	err error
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

// ConnectResultInterceptor captures only the terminal typed outcome. The HTTP
// middleware owns the instruments, so unary and streaming RPCs are never double counted.
func ConnectResultInterceptor() connect.ServerInterceptor {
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

type httpOutcome struct {
	result    string
	errorType string
}

func outcomeFromConnectError(err error) (httpOutcome, bool) {
	if err == nil {
		return httpOutcome{}, false
	}
	switch connect.CodeOf(err) {
	case connect.CodeCanceled:
		return httpOutcome{result: "client_canceled", errorType: "canceled"}, true
	case connect.CodeResourceExhausted:
		return httpOutcome{result: "saturation", errorType: "none"}, true
	case connect.CodeInvalidArgument, connect.CodeOutOfRange, connect.CodeUnauthenticated,
		connect.CodePermissionDenied, connect.CodeNotFound, connect.CodeAlreadyExists,
		connect.CodeAborted, connect.CodeFailedPrecondition:
		return httpOutcome{result: "quality", errorType: "none"}, true
	case connect.CodeDeadlineExceeded:
		return httpOutcome{result: "error", errorType: "deadline_exceeded"}, true
	case connect.CodeUnavailable:
		return httpOutcome{result: "error", errorType: "unavailable"}, true
	case connect.CodeInternal, connect.CodeDataLoss:
		return httpOutcome{result: "error", errorType: "internal"}, true
	default:
		return httpOutcome{result: "error", errorType: "other"}, true
	}
}

func classifyHTTPOutcome(status int, observation *connectObservation, ctxErr error) httpOutcome {
	if errors.Is(ctxErr, context.Canceled) {
		return httpOutcome{result: "client_canceled", errorType: "canceled"}
	}
	if errors.Is(ctxErr, context.DeadlineExceeded) {
		return httpOutcome{result: "error", errorType: "deadline_exceeded"}
	}
	if observation != nil {
		if outcome, ok := outcomeFromConnectError(observation.outcome()); ok {
			return outcome
		}
	}
	switch {
	case status == http.StatusTooManyRequests:
		return httpOutcome{result: "saturation", errorType: "none"}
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
		return httpOutcome{result: "error", errorType: errorType}
	case status >= 400:
		return httpOutcome{result: "quality", errorType: "none"}
	default:
		return httpOutcome{result: "success", errorType: "none"}
	}
}

func requestRoute(routes chi.Routes, method, path string) string {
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
	return NormalizeRoute(path, pattern)
}

// HTTPMiddleware measures every application request with finite method/route,
// status, result, and error attributes. The raw URL and raw method are never emitted.
func HTTPMiddleware(routes chi.Routes) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			started := time.Now()
			method := NormalizeMethod(r.Method)
			route := requestRoute(routes, r.Method, r.URL.Path)
			activeAttrs := metric.WithAttributes(
				attribute.String("http.request.method", method),
				attribute.String("http.route", route),
			)
			// Bind the request to one generation without locking application work.
			instrumentsMu.RLock()
			requestDuration := httpRequestDuration
			activeRequests := httpActiveRequests
			activeRequests.Add(r.Context(), 1, activeAttrs)
			instrumentsMu.RUnlock()
			observation := &connectObservation{}
			r = r.WithContext(context.WithValue(r.Context(), connectObservationKey{}, observation))
			ww := chimw.NewWrapResponseWriter(w, r.ProtoMajor)
			defer func() {
				instrumentsMu.RLock()
				defer instrumentsMu.RUnlock()
				activeRequests.Add(r.Context(), -1, activeAttrs)
				status := ww.Status()
				if status == 0 {
					status = http.StatusOK
				}
				outcome := classifyHTTPOutcome(status, observation, r.Context().Err())
				attrs := []attribute.KeyValue{
					attribute.String("http.request.method", method),
					attribute.String("http.route", route),
					attribute.String("result", outcome.result),
					attribute.String("error.type", outcome.errorType),
				}
				if value, ok := normalizeHTTPStatus(status); ok {
					attrs = append(attrs, attribute.String("http.response.status_code", value))
				}
				requestDuration.Record(r.Context(), time.Since(started).Seconds(), metric.WithAttributes(attrs...))
			}()
			next.ServeHTTP(ww, r)
		})
	}
}
