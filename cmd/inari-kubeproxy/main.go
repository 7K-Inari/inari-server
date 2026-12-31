// inari-kubeproxy is the kubectl gateway data plane (plan §7.2): it
// terminates user kubectl TLS on /proxy/*, validates Keycloak JWTs
// statelessly (JWKS), checks OpenFGA cluster:kubectl per request, mints
// Impersonate-* headers, and muxes requests onto per-cluster tunnel streams
// dialed out by in-cluster inari-tunnel-agents. The control plane
// (inari-server) carries zero tunnel bytes.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/open-feature/go-sdk/openfeature"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/buildinfo"
	"github.com/7K-Inari/inari-server/internal/cache"
	"github.com/7K-Inari/inari-server/internal/clusterregistry"
	"github.com/7K-Inari/inari-server/internal/config"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/featureflags"
	"github.com/7K-Inari/inari-server/internal/kubeproxy"
	"github.com/7K-Inari/inari-server/internal/logging"
	"github.com/7K-Inari/inari-server/internal/metrics"
	"github.com/7K-Inari/inari-server/internal/tenancy"
)

func main() {
	if err := run(); err != nil {
		slog.Error("fatal", "error", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.LoadKubeproxy()
	if err != nil {
		return err
	}
	log := logging.New(cfg.LogLevel, cfg.LogFormat)
	slog.SetDefault(log)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	database, err := db.ConnectWithPoolConfig(ctx, cfg.DatabaseURL, cfg.DatabasePool)
	if err != nil {
		return err
	}
	defer database.Close()

	// Stateless JWT validators (JWKS via OIDC discovery): users present
	// kubelogin tokens (aud kubernetes); tunnel agents present
	// client-credentials tokens from tunnel-<cluster-id> clients.
	userValidator, err := authn.NewOIDCValidator(ctx, cfg.OIDCIssuerURL, cfg.UserAudience)
	if err != nil {
		return err
	}
	agentValidator, err := authn.NewOIDCValidator(ctx, cfg.OIDCIssuerURL, tenancy.TunnelAudience)
	if err != nil {
		return err
	}

	fgaStore, err := authz.NewOpenFGAStoreV2(ctx, cfg.OpenFGAAPIURL, cfg.OpenFGAStoreName)
	if err != nil {
		return err
	}
	organizationStores, err := authz.NewOrganizationStoreResolver(fgaStore)
	if err != nil {
		return err
	}
	semanticAuthorizer, err := authz.NewDirectSemanticAuthorizer(organizationStores)
	if err != nil {
		return err
	}
	cacheBackend, err := cache.New(cache.Config{
		Backend:          cfg.CacheBackend,
		RedisURL:         cfg.RedisURL,
		MemoryMaxEntries: cfg.CacheMemoryMaxEntries,
	})
	if err != nil {
		return err
	}
	defer func() { _ = cacheBackend.Close(context.Background()) }()
	// Kubectl access is a sensitive fresh-check path: every request goes directly
	// to OpenFGA so group/tuple revocation never waits for a PEP cache TTL.

	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "inari-kubeproxy"
	}
	instanceID := os.Getenv("INARI_AGENT_INSTANCE_ID")
	if instanceID == "" {
		instanceID = hostname + "/" + uuid.NewString()
	}
	metricsHandler, metricsShutdown, err := metrics.New(metrics.Config{
		ServiceName:           "inari-kubeproxy",
		ServiceVersion:        buildinfo.Version,
		ServiceInstanceID:     instanceID,
		DeploymentEnvironment: cfg.DeploymentEnvironment,
		OTLPEnabled:           cfg.OTLPMetricsEnabled,
		RuntimeMetricsEnabled: true,
		Logger:                log,
	})
	if err != nil {
		return err
	}
	sessions := kubeproxy.NewSessionRegistry()
	var proxyMetrics *kubeproxy.Metrics
	cleanupOnReturn := true
	defer func() {
		if !cleanupOnReturn {
			return
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancel()
		if proxyMetrics != nil {
			_ = proxyMetrics.Close()
		}
		_ = metricsShutdown(shutdownCtx)
	}()
	proxyMetrics, err = kubeproxy.NewMetrics(sessions)
	if err != nil {
		return err
	}

	// Runtime feature flags (kill-switch v2): DB-backed OpenFeature provider
	// (direct Postgres read — kubeproxy has no NATS); an explicitly SET
	// INARI_KUBECTL_ACCESS_ENABLED overrides runtime state.
	var flags kubeproxy.FlagEvaluator
	if cfg.KubectlAccessEnabled != nil {
		flags = kubeproxy.StaticFlagEvaluator{Enabled: *cfg.KubectlAccessEnabled}
	} else {
		flagStore := featureflags.NewStore()
		if err := openfeature.SetNamedProviderAndWait(featureflags.ProviderDomain,
			featureflags.NewDBProvider(database.Pool, flagStore, cacheBackend, cfg.CacheBackend, cfg.CacheFlagsTTL)); err != nil {
			return err
		}
		flags = featureflags.NewResolver(openfeature.NewClient(featureflags.ProviderDomain), nil)
	}

	tenantResolver := tenancy.NewService(database, nil, tenancy.NewStore(), nil)
	clusterResolver := clusterregistry.NewService(database, nil, clusterregistry.NewStore(), nil, time.Hour, false)
	semanticChecker, err := kubeproxy.NewSemanticChecker(tenantResolver, clusterResolver, semanticAuthorizer)
	if err != nil {
		return err
	}
	proxy, err := kubeproxy.NewSemanticProxyHandler(kubeproxy.ProxyConfig{
		Flags:       flags,
		Validator:   userValidator,
		Sessions:    sessions,
		DB:          database,
		Audit:       audit.NewStore(),
		MaxLifetime: cfg.MaxTunnelLifetime,
		OpenTimeout: cfg.OpenResultTimeout,
		Metrics:     proxyMetrics,
	}, semanticChecker)
	if err != nil {
		return err
	}

	router, err := kubeproxy.NewServer(kubeproxy.ServerConfig{
		Proxy:     proxy,
		Flags:     flags,
		Sessions:  sessions,
		Heartbeat: kubeproxy.NewHeartbeatWriter(database.Pool, hostname, proxyMetrics),
		AgentAuth: agentValidator,
		ByteCap:   cfg.ConnByteCap,
		Ready:     database.Ping,
		Metrics:   proxyMetrics,
	})
	if err != nil {
		return err
	}

	// h2c so Connect-RPC streaming works without TLS termination in front;
	// HTTP/1.1 stays enabled for kubectl and health checks (same pattern as
	// cmd/inari-server).
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)

	srv := &http.Server{
		Addr:    cfg.ListenAddr,
		Handler: router,
		// No ReadHeaderTimeout: bidi tunnel streams are long-lived; timeouts
		// belong at the LB/Ingress layer.
		Protocols: protocols,
	}
	metricsServer := &http.Server{
		Addr:              cfg.MetricsAddr,
		Handler:           metricsHandler,
		ReadHeaderTimeout: 5 * time.Second,
	}
	// Runtime flag flips close live tunnel sessions (kill-switch v2): new
	// connects are rejected in TunnelHandler.Connect; the watcher handles
	// sessions that were live before the flip.
	go kubeproxy.NewFlagWatcher(flags, sessions).Run(ctx)

	errCh := make(chan error, 2)
	go func() {
		log.Info("listening", "addr", cfg.ListenAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	go func() {
		log.Info("metrics listening", "addr", cfg.MetricsAddr)
		if err := metricsServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	shutdownErr := waitForKubeproxyShutdown(ctx, srv, metricsServer, sessions, proxyMetrics, metricsShutdown, errCh, cfg.ShutdownTimeout)
	cleanupOnReturn = false
	return shutdownErr
}
