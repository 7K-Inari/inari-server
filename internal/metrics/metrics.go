// Package metrics is the control plane's OTel metrics seam: a Prometheus
// exporter mounted at /metrics plus the shared instruments for the cache
// layer (ADR-0010). Instruments are created from the global meter provider
// (set by New) so call sites never thread a provider through constructors.
package metrics

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"time"

	promclient "github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	otelprom "go.opentelemetry.io/otel/exporters/prometheus"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
)

// Cache label values.
const (
	CachePEP    = "pep"
	CacheTenant = "tenant"
	CacheFlags  = "flags"
)

// Operation label values.
const (
	OpGet       = "get"
	OpSet       = "set"
	OpDelete    = "delete"
	OpIncrement = "increment"
)

// Result label values.
const (
	ResultHit     = "hit"
	ResultMiss    = "miss"
	ResultError   = "error"
	ResultAllowed = "allowed"
	ResultDenied  = "denied"
)

var (
	meter = otel.Meter("github.com/7K-Inari/inari-server")

	cacheOps           metric.Int64Counter
	cacheInvalidations metric.Int64Counter
	fgaChecks          metric.Int64Counter
	fgaCheckDuration   metric.Float64Histogram
	kubeproxyConns     metric.Int64Counter
	kubeproxySessions  metric.Int64UpDownCounter
)

func initializeInstruments() {
	meter = otel.Meter("github.com/7K-Inari/inari-server")
	cacheOps, _ = meter.Int64Counter("inari.cache.operations",
		metric.WithDescription("Cache operations by cache, backend, operation, and result."))
	cacheInvalidations, _ = meter.Int64Counter("inari.cache.invalidations",
		metric.WithDescription("Cache invalidation events by cache."))
	fgaChecks, _ = meter.Int64Counter("inari.fga.check",
		metric.WithDescription("OpenFGA Check evaluations, tagged by whether the result came from the PEP cache."))
	fgaCheckDuration, _ = meter.Float64Histogram("inari.fga.check.duration",
		metric.WithDescription("OpenFGA Check latency in seconds (uncached calls measure the FGA round trip)."),
		metric.WithUnit("s"))
	kubeproxyConns, _ = meter.Int64Counter("inari.kubeproxy.connections",
		metric.WithDescription("Proxied kubectl connections by result (open, close, byte_cap_exceeded, no_tunnel)."))
	kubeproxySessions, _ = meter.Int64UpDownCounter("inari.kubeproxy.tunnel_sessions",
		metric.WithDescription("Live tunnel-agent sessions by event (register, unregister)."))
	initializeRuntimeInstruments()
	initializeHTTPInstruments()
}

func init() {
	initializeInstruments()
}

// Config owns service resource identity and optional export behavior.
type Config struct {
	ServiceName           string
	ServiceVersion        string
	ServiceInstanceID     string
	DeploymentEnvironment string
	OTLPEnabled           bool
	OTLPExportInterval    time.Duration
	AgentSessions         *AgentSessionMetricsState
	RuntimeMetricsEnabled bool
	Logger                *slog.Logger
}

func defaultConfig() Config {
	cfg := Config{
		ServiceName:           os.Getenv("OTEL_SERVICE_NAME"),
		ServiceVersion:        os.Getenv("OTEL_SERVICE_VERSION"),
		ServiceInstanceID:     os.Getenv("INARI_AGENT_INSTANCE_ID"),
		DeploymentEnvironment: os.Getenv("INARI_DEPLOYMENT_ENVIRONMENT"),
		OTLPExportInterval:    60 * time.Second,
		Logger:                slog.Default(),
	}
	cfg.OTLPEnabled = os.Getenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT") != "" || os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") != ""
	if raw := os.Getenv("OTEL_METRIC_EXPORT_INTERVAL"); raw != "" {
		if milliseconds, err := strconv.Atoi(raw); err == nil && milliseconds > 0 {
			cfg.OTLPExportInterval = time.Duration(milliseconds) * time.Millisecond
		}
	}
	return cfg
}

var (
	apiHTTPBuckets       = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10}
	commandACKBuckets    = []float64{0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30, 60}
	eventDeliveryBuckets = []float64{0.01, 0.05, 0.1, 0.5, 1, 2, 5, 10, 30, 60, 300}
	syncBuckets          = []float64{0.5, 1, 5, 10, 30, 60, 120, 180, 300, 600}
	batchSizeBuckets     = []float64{1, 2, 5, 10, 25, 64, 128, 256}
)

func histogramView(name string, boundaries []float64) sdkmetric.View {
	return sdkmetric.NewView(
		sdkmetric.Instrument{Name: name},
		sdkmetric.Stream{Aggregation: sdkmetric.AggregationExplicitBucketHistogram{Boundaries: boundaries}},
	)
}

func catalogViews() []sdkmetric.View {
	views := make([]sdkmetric.View, 0, 14)
	for _, view := range []struct {
		names      []string
		boundaries []float64
	}{
		{names: []string{"http.server.request.duration", "inari.fga.check.duration", "inari.agent.session.renewal.duration", "inari.capability.operation.duration"}, boundaries: apiHTTPBuckets},
		{names: []string{"inari.agent.command.duration", "inari.agent.command.roundtrip.duration"}, boundaries: commandACKBuckets},
		{names: []string{"inari.outbox.delivery.duration", "inari.authz.reconciliation.duration", "inari.agent.session.ownership.convergence.duration"}, boundaries: eventDeliveryBuckets},
		{names: []string{"inari.authz.rebuild.duration", "inari.agent.registration.duration", "inari.agent.stream.establish.duration", "inari.agent.sync.duration"}, boundaries: syncBuckets},
		{names: []string{"inari.agent.command.delivered_batch.size"}, boundaries: batchSizeBuckets},
	} {
		for _, name := range view.names {
			views = append(views, histogramView(name, view.boundaries))
		}
	}
	return views
}

// New builds service-owned readers on an isolated Prometheus registry and
// installs the MeterProvider globally. With no explicit config, standard OTel
// and existing Inari deployment environment variables supply resource identity.
// The returned handler serves only GET /metrics; shutdown flushes all readers.
func New(configs ...Config) (http.Handler, func(context.Context) error, error) {
	cfg := defaultConfig()
	if len(configs) > 0 {
		provided := configs[0]
		if provided.ServiceName != "" {
			cfg.ServiceName = provided.ServiceName
		}
		if provided.ServiceVersion != "" {
			cfg.ServiceVersion = provided.ServiceVersion
		}
		if provided.ServiceInstanceID != "" {
			cfg.ServiceInstanceID = provided.ServiceInstanceID
		}
		if provided.DeploymentEnvironment != "" {
			cfg.DeploymentEnvironment = provided.DeploymentEnvironment
		}
		if provided.OTLPEnabled {
			cfg.OTLPEnabled = true
		}
		if provided.OTLPExportInterval > 0 {
			cfg.OTLPExportInterval = provided.OTLPExportInterval
		}
		if provided.AgentSessions != nil {
			cfg.AgentSessions = provided.AgentSessions
		}
		if provided.RuntimeMetricsEnabled {
			cfg.RuntimeMetricsEnabled = true
		}
		if provided.Logger != nil {
			cfg.Logger = provided.Logger
		}
	}
	res, err := resourceForConfig(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("metrics: resource: %w", err)
	}
	reg := promclient.NewRegistry()
	if cfg.RuntimeMetricsEnabled {
		runtimeRegisterer := promclient.WrapRegistererWith(prometheusResourceLabels(res), reg)
		if err := runtimeRegisterer.Register(collectors.NewGoCollector()); err != nil {
			return nil, nil, fmt.Errorf("metrics: Go runtime collector: %w", err)
		}
		if err := runtimeRegisterer.Register(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{})); err != nil {
			return nil, nil, fmt.Errorf("metrics: process runtime collector: %w", err)
		}
	}
	exp, err := otelprom.New(
		otelprom.WithRegisterer(reg),
		otelprom.WithResourceAsConstantLabels(resourceConstantLabelFilter()),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("metrics: prometheus exporter: %w", err)
	}
	opts := []sdkmetric.Option{sdkmetric.WithReader(exp), sdkmetric.WithResource(res)}
	if cfg.OTLPEnabled {
		otlpExporter, otlpErr := otlpmetrichttp.New(context.Background())
		if otlpErr != nil {
			cfg.Logger.Warn("optional OTLP metrics exporter disabled", "error", otlpErr)
		} else {
			periodic := sdkmetric.NewPeriodicReader(otlpExporter, sdkmetric.WithInterval(cfg.OTLPExportInterval))
			opts = append(opts, sdkmetric.WithReader(periodic))
		}
	}
	for _, view := range catalogViews() {
		opts = append(opts, sdkmetric.WithView(view))
	}
	mp := sdkmetric.NewMeterProvider(opts...)
	otel.SetMeterProvider(mp)
	initializeInstruments()
	var sessionCallback metric.Registration
	if cfg.AgentSessions != nil {
		sessionCallback, err = meter.RegisterCallback(func(_ context.Context, observer metric.Observer) error {
			observer.ObserveInt64(agentSessionsLocal, cfg.AgentSessions.localSnapshot())
			if count, valid := cfg.AgentSessions.globalSnapshot(); valid {
				observer.ObserveInt64(agentSessionsActive, count)
			}
			return nil
		}, agentSessionsActive, agentSessionsLocal)
		if err != nil {
			_ = mp.Shutdown(context.Background())
			return nil, nil, fmt.Errorf("metrics: agent session callback: %w", err)
		}
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	shutdown := func(ctx context.Context) error {
		if sessionCallback != nil {
			if err := sessionCallback.Unregister(); err != nil {
				_ = mp.Shutdown(ctx)
				return err
			}
		}
		return mp.Shutdown(ctx)
	}
	return mux, shutdown, nil
}

// RecordCacheOp counts one cache operation (hit/miss/error drives the hit
// ratio). Fail-open degradation shows up as result=error.
func RecordCacheOp(ctx context.Context, cacheName, backend, op, result string) {
	cacheOps.Add(ctx, 1, metric.WithAttributes(
		attribute.String("cache", cacheName),
		attribute.String("backend", backend),
		attribute.String("op", op),
		attribute.String("result", result),
	))
}

// RecordInvalidation counts one invalidation (PEP generation bump or tenant
// slug eviction).
func RecordInvalidation(ctx context.Context, cacheName string) {
	cacheInvalidations.Add(ctx, 1, metric.WithAttributes(attribute.String("cache", cacheName)))
}

// ObserveFGACheck records an OpenFGA Check evaluation: latency + allow/deny/
// error result, tagged cached=true|false. This is the primary evidence for
// the PEP cache p99 win (spike m1-openfga-performance).
func ObserveFGACheck(ctx context.Context, d time.Duration, result string, cached bool) {
	attrs := metric.WithAttributes(
		attribute.String("result", result),
		attribute.String("cached", strconv.FormatBool(cached)),
	)
	fgaChecks.Add(ctx, 1, attrs)
	fgaCheckDuration.Record(ctx, d.Seconds(), attrs)
}

// Kubeproxy connection result label values (plan §7.2).
const (
	KubeproxyOpen              = "open"
	KubeproxyClose             = "close"
	KubeproxyByteCapExceeded   = "byte_cap_exceeded"
	KubeproxyNoTunnel          = "no_tunnel"
	KubeproxySessionRegister   = "register"
	KubeproxySessionUnregister = "unregister"
)

// RecordKubeproxyConn counts one proxied kubectl connection event.
func RecordKubeproxyConn(ctx context.Context, result string) {
	kubeproxyConns.Add(ctx, 1, metric.WithAttributes(attribute.String("result", result)))
}

// RecordKubeproxySession tracks the live tunnel-session count.
func RecordKubeproxySession(ctx context.Context, event string) {
	var v int64 = 1
	if event != KubeproxySessionRegister {
		v = -1
	}
	kubeproxySessions.Add(ctx, v, metric.WithAttributes(attribute.String("event", event)))
}
