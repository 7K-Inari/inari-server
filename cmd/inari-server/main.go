// inari-server is the Inari control plane: a modular monolith where each
// module lives behind a strict internal interface (see AGENTS.md §5.2).
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/open-feature/go-sdk-contrib/providers/ofrep"
	"github.com/open-feature/go-sdk/openfeature"

	"github.com/7K-Inari/inari-server/internal/addons"
	"github.com/7K-Inari/inari-server/internal/adoption"
	"github.com/7K-Inari/inari-server/internal/agentgateway"
	"github.com/7K-Inari/inari-server/internal/approvals"
	"github.com/7K-Inari/inari-server/internal/artifactadmission"
	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/cache"
	"github.com/7K-Inari/inari-server/internal/capabilities"
	"github.com/7K-Inari/inari-server/internal/catalog"
	"github.com/7K-Inari/inari-server/internal/cloudaccounts"
	"github.com/7K-Inari/inari-server/internal/clusterdex"
	"github.com/7K-Inari/inari-server/internal/clusterregistry"
	"github.com/7K-Inari/inari-server/internal/config"
	"github.com/7K-Inari/inari-server/internal/cryptoenvelope"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/deploymentplan"
	"github.com/7K-Inari/inari-server/internal/extensionhost"
	"github.com/7K-Inari/inari-server/internal/featureflags"
	"github.com/7K-Inari/inari-server/internal/fleetmanager"
	"github.com/7K-Inari/inari-server/internal/gitrepos"
	"github.com/7K-Inari/inari-server/internal/gitwebhook"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/inventory"
	"github.com/7K-Inari/inari-server/internal/kubeproxy"
	"github.com/7K-Inari/inari-server/internal/leaderlease"
	"github.com/7K-Inari/inari-server/internal/logging"
	"github.com/7K-Inari/inari-server/internal/metrics"
	"github.com/7K-Inari/inari-server/internal/notifications"
	"github.com/7K-Inari/inari-server/internal/oci"
	"github.com/7K-Inari/inari-server/internal/orchestrator"
	"github.com/7K-Inari/inari-server/internal/orchestrator/gitprovider"
	gitgithub "github.com/7K-Inari/inari-server/internal/orchestrator/gitprovider/github"
	"github.com/7K-Inari/inari-server/internal/planlimits"
	"github.com/7K-Inari/inari-server/internal/platformresources"
	"github.com/7K-Inari/inari-server/internal/policyservice"
	"github.com/7K-Inari/inari-server/internal/rbacmaterialize"
	"github.com/7K-Inari/inari-server/internal/resourcetargets"
	"github.com/7K-Inari/inari-server/internal/restsurface"
	"github.com/7K-Inari/inari-server/internal/retention"
	"github.com/7K-Inari/inari-server/internal/rice"
	"github.com/7K-Inari/inari-server/internal/scaffold"
	"github.com/7K-Inari/inari-server/internal/secrets"
	"github.com/7K-Inari/inari-server/internal/secretstores"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/tenancy/gitkeys"
	"github.com/7K-Inari/inari-server/internal/tenantzonefactory"
	"github.com/7K-Inari/inari-server/internal/types"
	"github.com/7K-Inari/inari-server/internal/usergit"
	"github.com/7K-Inari/inari-server/internal/verification"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	trustedsource "github.com/7K-Inari/inari-api/contract/trustedsource/v1"
	agentv1connect "github.com/7K-Inari/inari-api/gen/go/inari/agent/v1/agentv1connect"
	"github.com/7K-Inari/inari-api/gen/go/inari/extensions/v1/extensionsv1connect"
)

func main() {
	if handled, err := runMaintenance(context.Background(), os.Args[1:], os.Stdout); handled {
		if err != nil {
			slog.Error("maintenance failed", "error", err)
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil {
		slog.Error("fatal", "error", err)
		os.Exit(1)
	}
}

// Narrow seams so the router is unit-testable without a database.
type inventoryStatusSink interface {
	ApplyStatus(ctx context.Context, orgID, clusterID string, upd inventory.StatusUpdate) (bool, error)
}

type platformStatusSink interface {
	ApplyStatus(ctx context.Context, clusterID string, upd platformresources.StatusUpdate) (bool, error)
}

// statusSinkRouter is the composite agentgateway StatusSink: platform
// resource updates (the rendered replacement kinds: native DNSEndpoint, the
// tenantnamespace KRO instance, provider-keycloak claims) go to the
// platformresources module, everything else to the Resources Inventory.
type statusSinkRouter struct {
	inv  inventoryStatusSink
	plat platformStatusSink
}

func (r statusSinkRouter) ApplyStatus(ctx context.Context, orgID, clusterID string, upd agentgateway.StatusUpdate) (bool, error) {
	if platformresources.IsPlatformKind(upd.Resource.Kind) {
		return r.plat.ApplyStatus(ctx, clusterID, platformresources.StatusUpdate{
			Resource: upd.Resource, Health: upd.Health, Message: upd.Message, ObservedAt: upd.ObservedAt,
		})
	}
	return r.inv.ApplyStatus(ctx, orgID, clusterID, inventory.StatusUpdate{
		Resource: upd.Resource, Health: upd.Health, Sync: upd.Sync, Message: upd.Message,
		ObservedRevision: upd.ObservedRevision, SyncOperationID: upd.SyncOperationID,
		SyncOperationPhase: upd.SyncOperationPhase, OperationFinishedAt: upd.OperationFinishedAt,
	})
}

// tzfClusterLifecycle adapts clusterregistry.Service to the TZF
// ClusterLifecycle seam (cordon + ownership-checked drain).
type tzfClusterLifecycle struct{ reg *clusterregistry.Service }

func (a tzfClusterLifecycle) Cordon(ctx context.Context, actor, clusterID string) error {
	_, err := a.reg.CordonCluster(ctx, actor, clusterID)
	return err
}

func (a tzfClusterLifecycle) Decommission(ctx context.Context, actor, clusterID string, force bool) ([]string, error) {
	_, drained, err := a.reg.DecommissionCluster(ctx, actor, clusterID, force)
	return drained, err
}

// scaffoldGitConfigResolver adapts inventory.Store to the scaffold
// GitConfigResolver seam (M8.W6): per-tenant scaffold git org override.
type scaffoldGitConfigResolver struct {
	d     *db.DB
	store *inventory.Store
}

func (a scaffoldGitConfigResolver) GitConfigForOrg(ctx context.Context, orgID string) (*types.TenantGitConfig, error) {
	return a.store.GitConfig(ctx, a.d.Pool, orgID)
}

// scaffoldTenantResolver adapts tenancy.Service + clusterregistry.Service
// to the scaffold TenantContextResolver seam (M8.W3/W4): scaffold runs
// carry the org ID, and templates get the slug-derived namespace + members
// group path. ClusterID is the tenant's first registered cluster (slice 1
// assumes one cluster per tenant) — the ArgoCD registration target.
type scaffoldTenantResolver struct {
	tenants  *tenancy.Service
	clusters *clusterregistry.Service
}

func (a scaffoldTenantResolver) ResolveTenant(ctx context.Context, orgID string) (*scaffold.TenantContext, error) {
	org, err := a.tenants.GetTenantByID(ctx, orgID)
	if err != nil {
		return nil, err
	}
	tc := &scaffold.TenantContext{
		Slug: org.Slug, OrgID: org.ID,
		Namespace: org.Slug, // TZF tenant-namespace convention
		GroupPath: tenancy.GroupPath(org.Slug, "members"),
	}
	clusters, err := a.clusters.ListClusters(ctx, orgID)
	if err != nil {
		return nil, fmt.Errorf("list tenant clusters: %w", err)
	}
	if len(clusters) > 0 {
		tc.ClusterID = clusters[0].ID
	}
	return tc, nil
}

// repoStoreAdapter maps the inventory store onto the gitprovider.RepoStore
// seam (drops the db.Querier — the pool is bound here).
type repoStoreAdapter struct {
	store *inventory.Store
	db    *db.DB
}

func (a repoStoreAdapter) GetGitRepo(ctx context.Context, orgID, id string) (*types.TenantGitRepo, error) {
	return a.store.GetGitRepo(ctx, a.db.Pool, orgID, id)
}

func (a repoStoreAdapter) GetDefaultGitRepo(ctx context.Context, orgID string) (*types.TenantGitRepo, error) {
	return a.store.GetDefaultGitRepo(ctx, a.db.Pool, orgID)
}

// instanceGetterAdapter binds inventory.Store to the orchestrator's
// InstanceGetter seam (recorded-repo enforcement on mutations).
type instanceGetterAdapter struct {
	store *inventory.Store
	db    *db.DB
}

func (a instanceGetterAdapter) GetInstance(ctx context.Context, id string) (*types.ResourceInstance, error) {
	return a.store.Get(ctx, a.db.Pool, id)
}

// outboxAppender binds audit.AppendOutbox to the gitwebhook.OutboxAppender
// seam (the ingress appends deliveries outside an explicit TX).
type outboxAppender struct{}

func (outboxAppender) AppendOutbox(ctx context.Context, q db.Querier, orgID, eventType string, payload any) error {
	return audit.AppendOutbox(ctx, q, orgID, eventType, payload)
}

// baselineReposAdapter registers the zone's state repo in the
// tenant_git_repos registry (tenantzonefactory.BaselineRepos seam,
// Feature A). Idempotent: upsert keyed on (org_id, 'baseline').
type baselineReposAdapter struct {
	store *inventory.Store
	db    *db.DB
}

func (a baselineReposAdapter) EnsureDefaultBaselineRepo(ctx context.Context, orgID, repo string) error {
	return a.store.UpsertGitRepo(ctx, a.db.Pool, &types.TenantGitRepo{
		OrgID: orgID, Name: "baseline", Repo: repo,
		Provider: types.GitRepoProviderGitHub, Scope: types.GitRepoScopePlatform,
		CommitPolicy: types.CommitPolicyDirect, BaseBranch: "main", IsDefault: true,
	})
}

// BindClusterBaseline binds the zone's cluster to the org default row (the
// cluster record predates the row in the zone flow).
func (a baselineReposAdapter) BindClusterBaseline(ctx context.Context, clusterID string) error {
	return a.store.BindClusterBaselineToDefault(ctx, a.db.Pool, clusterID)
}

// baselineRepoLookupAdapter adapts inventory.Store to the agentgateway's
// BaselineRepoLookup seam (Feature A).
type baselineRepoLookupAdapter struct {
	store *inventory.Store
	db    *db.DB
}

func (a baselineRepoLookupAdapter) BaselineRepo(ctx context.Context, clusterID string) (string, error) {
	return a.store.BaselineRepo(ctx, a.db.Pool, clusterID)
}

// policyCheckerAdapter maps the orchestrator's policy seam onto the Policy
// Service (plan §5.11).
type policyCheckerAdapter struct{ ps *policyservice.Service }

func (a policyCheckerAdapter) PreFlight(ctx context.Context, in orchestrator.PolicyInput) (*types.PolicyDecision, error) {
	return a.ps.PreFlight(ctx, policyservice.PreFlightInput{
		OrgID: in.OrgID, ItemID: in.ItemID, Version: in.Version, ClusterID: in.ClusterID,
		Spec: in.Spec, Requester: in.Requester,
		ClusterLabels: in.ClusterLabels, ClusterDistribution: in.ClusterDistribution,
	})
}

func (a policyCheckerAdapter) RenderCheck(ctx context.Context, orgID string, manifests ...[]byte) (*types.PolicyDecision, error) {
	return a.ps.RenderCheck(ctx, orgID, manifests...)
}

// buildGitResolver selects the git backend (fake for dev/tests; GitHub App
// credentials in production, §12.1/2). The github backend resolves the
// provider per registry row: row-level BYO app override when present, else
// the platform app with a per-org installation discovered at runtime.
func buildGitResolver(cfg *config.Config, database *db.DB) (gitprovider.Resolver, error) {
	if cfg.GitProvider == "local" {
		// Filesystem-backed bare repos (dev/e2e): real commits an external
		// syncer can clone — the fake provider keeps nothing observable.
		return gitprovider.StaticResolver{P: gitprovider.NewLocal(cfg.GitLocalRoot)}, nil
	}
	if cfg.GitProvider != "github" {
		return gitprovider.StaticResolver{P: gitprovider.NewFake()}, nil
	}
	loader := gitkeys.Loader{MountRoot: cfg.TenantGitKeyMountRoot}
	return gitgithub.NewResolver(gitgithub.ResolverConfig{
		PlatformAppID:          cfg.GitHubAppID,
		PlatformPrivateKeyFile: cfg.GitHubAppPrivateKeyFile,
		PlatformAPIBase:        cfg.GitHubAPIBase,
		PlatformAppSlug:        cfg.GitHubAppSlug,
		CacheTTL:               cfg.GitHubInstallCacheTTL,
		KeyLoader:              loader.Load,
		OnResolved:             gitAuthAuditHook(database),
	})
}

// gitAuthAuditHook writes credential-resolution events to the outbox.
// Shared by the App resolver (models A/B) and the user resolver
// (model C).
func gitAuthAuditHook(database *db.DB) func(context.Context, gitgithub.ResolvedEvent) {
	return func(_ context.Context, ev gitgithub.ResolvedEvent) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := database.WithTx(ctx, func(tx pgx.Tx) error {
			return audit.AppendOutbox(ctx, tx, ev.OrgID, types.EventTenantGitAuthResolved, types.TenantGitAuthResolvedPayload{
				OrgID: ev.OrgID, AuthModel: string(ev.AuthModel), AppID: ev.AppID,
				InstallationID: ev.InstallationID, APIBase: ev.APIBase, Result: ev.Result,
				UserSub: ev.UserSub, ConnectionID: ev.ConnectionID,
			})
		}); err != nil {
			slog.Warn("git auth audit event failed", "org", ev.OrgID, "result", ev.Result, "error", err)
		}
	}
}

// userGitLookup adapts usergit.Service to the model-C resolver's metadata
// seam (metadata only — token material stays inside usergit).
func userGitLookup(svc *usergit.Service) gitgithub.LookupConnectionFunc {
	return func(ctx context.Context, orgID, userSub, provider string) (*gitgithub.Connection, error) {
		conns, err := svc.List(ctx, orgID, userSub)
		if err != nil {
			return nil, err
		}
		for _, c := range conns {
			if c.Provider == provider {
				return &gitgithub.Connection{
					ID: c.ID, Provider: c.Provider,
					ProviderLogin: c.ProviderLogin, APIBase: c.APIBase,
				}, nil
			}
		}
		return nil, gitgithub.ErrConnectionNotFound
	}
}

// buildUserGitService assembles the W4 user-git module. Returns (nil, nil)
// when disabled or when the KEK/app credentials are unavailable (fail-open,
// mirroring the credential vault); configuration errors surface as errors.
func buildUserGitService(cfg *config.Config, database *db.DB, auditStore *audit.Store, log *slog.Logger) (*usergit.Service, error) {
	if !cfg.UserGitEnabled {
		return nil, nil
	}
	var kek usergit.KEK
	switch cfg.UserGitKEKBackend {
	case "transit":
		raw, err := os.ReadFile(cfg.UserGitTransitTokenFile)
		if err != nil {
			return nil, fmt.Errorf("usergit: read transit token: %w", err)
		}
		kek, err = usergit.NewTransitKEK(cfg.UserGitTransitAddr, cfg.UserGitTransitMount,
			cfg.UserGitTransitKeyName, strings.TrimSpace(string(raw)), nil)
		if err != nil {
			return nil, err
		}
	default:
		key, err := usergit.LoadStaticKEK()
		if err != nil {
			log.Warn("usergit KEK unset: user git connections disabled", "reason", err)
			return nil, nil
		}
		kek, err = usergit.NewStaticKEK(key)
		if err != nil {
			return nil, err
		}
	}
	cipher, err := usergit.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	secretRaw, err := os.ReadFile(cfg.UserGitGitHubClientSecretFile)
	if err != nil {
		return nil, fmt.Errorf("usergit: read github client secret: %w", err)
	}
	secret := strings.TrimSpace(string(secretRaw))
	gh, err := usergit.NewGitHubProvider(usergit.GitHubConfig{
		ClientID:        cfg.UserGitGitHubClientID,
		ClientSecret:    secret,
		CallbackURL:     cfg.UserGitCallbackURL,
		Scopes:          cfg.UserGitGitHubScopes,
		AllowedAPIBases: cfg.UserGitAPIBaseAllowlist,
	})
	if err != nil {
		return nil, err
	}
	// OAuth state HMAC key: dedicated mounted file, else derived from the
	// client secret (stable across restarts, never persisted).
	stateKey := []byte(secret)
	if cfg.UserGitStateKeyFile != "" {
		raw, err := os.ReadFile(cfg.UserGitStateKeyFile)
		if err != nil {
			return nil, fmt.Errorf("usergit: read state key: %w", err)
		}
		stateKey = []byte(strings.TrimSpace(string(raw)))
	}
	sum := sha256.Sum256(stateKey)
	svc, err := usergit.NewService(database, usergit.NewStore(), auditStore, cipher,
		map[string]usergit.Provider{
			"github":  gh,
			"gitlab":  usergit.PlannedProvider{ProviderName: "gitlab"},
			"forgejo": usergit.PlannedProvider{ProviderName: "forgejo"},
		},
		sum[:], usergit.Config{
			UIReturnURL:     cfg.UserGitUIReturnURL,
			StateTTL:        cfg.UserGitStateTTL,
			AccessCacheSkew: cfg.UserGitAccessCacheSkew,
		})
	if err != nil {
		return nil, err
	}
	return svc, nil
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	log := logging.New(cfg.LogLevel, cfg.LogFormat)
	slog.SetDefault(log)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	runtime := newRuntimeSupervisor(ctx)
	ctx = runtime.Context()

	database, err := db.ConnectWithPoolConfig(ctx, cfg.DatabaseURL, cfg.DatabasePool)
	if err != nil {
		return err
	}
	defer database.Close()
	if err := database.Migrate(ctx); err != nil {
		return err
	}

	validator, err := authn.NewOIDCValidator(ctx, cfg.OIDCIssuerURL, cfg.OIDCClientID)
	if err != nil {
		return err
	}

	// Cache layer (ADR-0010): memory backend by default; redis when
	// INARI_CACHE_BACKEND=redis. A redis startup failure is fatal (operator
	// opted in); runtime failures are fail-open at every call site.
	cacheBackend, err := cache.New(cache.Config{
		Backend:          cfg.CacheBackend,
		RedisURL:         cfg.RedisURL,
		MemoryMaxEntries: cfg.CacheMemoryMaxEntries,
	})
	if err != nil {
		return err
	}
	defer func() { _ = cacheBackend.Close(context.Background()) }()

	instanceID := cfg.AgentInstanceID
	if instanceID == "" {
		host, _ := os.Hostname()
		if host == "" {
			host = "inari-server"
		}
		instanceID = host + "/" + uuid.NewString()
	}
	sessionMetrics := &metrics.AgentSessionMetricsState{}
	metricsHandler, metricsShutdown, err := metrics.New(metrics.Config{
		ServiceName:           "inari-server",
		ServiceVersion:        cfg.ServerVersion,
		ServiceInstanceID:     instanceID,
		DeploymentEnvironment: cfg.DeploymentEnvironment,
		OTLPEnabled:           cfg.OTLPMetricsEnabled,
		AgentSessions:         sessionMetrics,
		RuntimeMetricsEnabled: true,
		Logger:                log,
	})
	if err != nil {
		return err
	}
	runtime.Go(func(ctx context.Context) {
		runPoolMetrics(ctx, database, 15*time.Second, &metrics.PoolMetrics{})
	})

	// Multi-replica safety (ADR-0011): DB-backed leader leases gate the
	// singleton background loops below so exactly one replica drives each at
	// a time; failover is bounded by the lease TTL. Claim-based SKIP LOCKED
	// loops (outbox relay, scaffold reconcile) are already safe and are
	// intentionally NOT gated.
	leaser := leaderlease.New(database, leaderlease.Config{TTL: cfg.LeaderLeaseTTL})
	runLeased := func(name string, fn func(context.Context), logger *slog.Logger) {
		runtime.Go(func(ctx context.Context) {
			leaderlease.Run(ctx, leaser, name, fn, logger)
		})
	}

	// The FGA store/model bootstrap is itself multi-replica unsafe:
	// its list-then-create store selection races on a fresh 0->N install (OpenFGA
	// does not enforce store-name uniqueness), and each replica would pin a
	// different store id — split-brain authz where one pod's tuple writes
	// are invisible to the other's Checks. Serialize it with a one-shot
	// lease: waiting replicas re-list after acquiring and adopt the store
	// the winner created. A holder crashing mid-bootstrap frees the lease
	// after the TTL; the next acquirer simply re-runs the idempotent
	// bootstrap.
	bootstrapLease, err := leaser.Acquire(ctx, "authz-fga-bootstrap")
	if err != nil {
		return fmt.Errorf("acquire fga bootstrap lease: %w", err)
	}
	fgaStore, err := authz.NewOpenFGAStoreV2(ctx, cfg.OpenFGAAPIURL, cfg.OpenFGAStoreName)
	if relErr := bootstrapLease.Release(ctx); relErr != nil {
		slog.Warn("fga bootstrap lease release failed (expires via TTL)", "error", relErr)
	}
	if err != nil {
		return err
	}
	fgaInvalidating := authz.NewInvalidatingStore(fgaStore, cacheBackend, cfg.CacheBackend)
	// Tenant decisions use only typed ModelV2 semantics. The direct platform
	// checker is reserved for the fixed platform/org-creator exception.
	platformAuthorizer := authz.NewAuthorizer(fgaStore)
	organizationStores, err := authz.NewOrganizationStoreResolver(fgaStore)
	if err != nil {
		return err
	}
	semanticAuthorizer, err := authz.NewSemanticAuthorizer(organizationStores, cacheBackend, cfg.CacheBackend, cfg.CachePEPTTL)
	if err != nil {
		return err
	}

	// Runtime feature flags (kill-switch v2): DB-backed OpenFeature provider
	// is the built-in default; an explicitly SET INARI_KUBECTL_ACCESS_ENABLED
	// overrides runtime state (optionalBoolEnv three-state semantics).
	flagStore := featureflags.NewStore()
	if err := openfeature.SetNamedProviderAndWait(featureflags.ProviderDomain,
		featureflags.NewDBProvider(database.Pool, flagStore, cacheBackend, cfg.CacheBackend, cfg.CacheFlagsTTL)); err != nil {
		return err
	}
	flagEnvOverrides := map[string]bool{}
	if cfg.KubectlAccessEnabled != nil {
		flagEnvOverrides[featureflags.KeyKubectlAccessEnabled] = *cfg.KubectlAccessEnabled
	}
	flagResolver := featureflags.NewResolver(openfeature.NewClient(featureflags.ProviderDomain), flagEnvOverrides)
	// Optional external provider (ADR-0016 follow-up, OFREP e.g. Flipt): may
	// serve AuthorityExternalAllowed flags at platform scope only; the
	// resolver keeps kill-switches and cluster-scoped evaluation on the DB
	// provider. The data plane never wires this.
	if cfg.FlagsProvider == "ofrep" {
		if err := openfeature.SetNamedProviderAndWait(featureflags.ExternalProviderDomain,
			ofrep.NewProvider(cfg.FlagsProviderURL)); err != nil {
			return err
		}
		log.Info("external feature-flag provider configured (external-allowed platform flags only)",
			"provider", "ofrep", "url", cfg.FlagsProviderURL)
		flagResolver = flagResolver.WithExternal(openfeature.NewClient(featureflags.ExternalProviderDomain))
	}
	orgCache := tenancy.NewOrgCache(cacheBackend, cfg.CacheBackend, cfg.CacheTenantTTL)

	auditStore := audit.NewStore()
	notificationCipher, err := notificationCipherForProfile(cfg, log)
	if err != nil {
		return err
	}

	idp := tenancy.NewKeycloakAdmin(cfg.KeycloakBaseURL, cfg.KeycloakRealm, cfg.KeycloakClientID, cfg.KeycloakClientSecret)
	curator, err := tenancy.NewPlatformCuratorProvider(idp, cfg.PlatformCatalogCuratorGroup)
	if err != nil {
		return err
	}
	iamSvc, err := iam.NewService(database, semanticAuthorizer, curator)
	if err != nil {
		return err
	}
	clusterAccessSvc, err := iam.NewClusterAccessApplication(database, auditStore)
	if err != nil {
		return err
	}
	projectionWriter, err := iam.NewScopedProjectionWriter(fgaInvalidating, database)
	if err != nil {
		return err
	}
	projectionReader, err := iam.NewProjectionOpenFGAReader(ctx, cfg.OpenFGAAPIURL, cfg.OpenFGAStoreName)
	if err != nil {
		return err
	}
	iamCompiler, err := iam.NewCompiler(iam.DefaultCompilerLimits())
	if err != nil {
		return err
	}
	iamProjector, err := iam.NewProjector(database, iamCompiler, projectionWriter, projectionReader, iam.ProjectionOptions{Owner: "iam-projection-" + instanceID})
	if err != nil {
		return err
	}
	iamReprojection, err := iam.NewReprojectionHandler(iamProjector, iam.ReprojectionOptions{DocumentEventTypes: iam.ApplicationEventTypes()})
	if err != nil {
		return err
	}
	iamRebuilder, err := iam.NewRebuilder(iamProjector, iam.RebuildOptions{})
	if err != nil {
		return err
	}
	maintenanceFence, err := iam.NewPostgresGlobalMaintenanceFence(database)
	if err != nil {
		return err
	}
	authzRebuilder := &iamAuthorizationRecovery{rebuilder: iamRebuilder, fence: maintenanceFence}
	initialGate := httpserver.NewInitialReconciliationGate()
	keycloakSecurityGate := &realmSecurityGate{
		validator: idp,
		enabled:   cfg.DeploymentProfile == "production",
		expected:  cfg.KeycloakAccessTokenLifespanSeconds,
	}
	var limitsProvider planlimits.PlanLimitsProvider = planlimits.UnlimitedProvider{}
	if cfg.PlanLimitsProvider == "keycloak" {
		limitsProvider = planlimits.NewKeycloakProvider(idp)
	}
	limitsProvider = planlimits.NewCachedProvider(limitsProvider, cfg.PlanLimitsCacheTTL)
	limitEvaluator := planlimits.NewEvaluator(limitsProvider, cfg.PlanLimitsUpgradeURL)
	adoptionStore := adoption.NewStore(database)
	adoptionService := adoption.NewService(adoptionStore, limitEvaluator)
	activityRecorder := adoption.NewActivityRecorder(adoptionStore)
	riceStore := rice.NewStore(database, auditStore).WithReachEvaluator(rice.AdoptionReachEvaluator{Service: adoptionService})
	adoptionRunner := adoption.NewRunner(adoptionStore, adoptionService, cfg.AdoptionRefreshInterval, cfg.AdoptionBatch)
	var meteringEmitter planlimits.MeteringEventEmitter = planlimits.NoopMeteringEmitter{}
	if cfg.MeteringEmitter == "outbox" {
		meteringEmitter = planlimits.NewOutboxEmitter(database)
	}
	platformResourcesSvc := platformresources.NewService(database, platformresources.NewStore(), auditStore).
		WithMetrics(metrics.PlatformResourceMetrics{})
	tenantStore := tenancy.NewStore()
	svc := tenancy.NewService(database, idp, tenantStore, auditStore).
		WithLimitEvaluator(limitEvaluator).
		WithMeteringEventEmitter(meteringEmitter).
		WithClientManager(idp).
		WithIdentityProviderManager(idp).
		WithPlatformResources(platformResourcesSvc).
		WithOrgCache(orgCache)
	// Tenant-lookup wiring: resolves org slugs for the registration-time
	// keycloak client claim render.
	platformResourcesSvc.WithTenantLookup(svc)
	// Platform pseudo-org (ADR-0005, D1): seed the reserved "platform" org so
	// the 7kgroup platform cluster registers through the standard org-scoped
	// cluster registry flow. Idempotent; mirrors SeedPlatformApps below.
	// Runs before the backfill so the platform org gets base resources too.
	if err := svc.SeedPlatformOrg(ctx); err != nil {
		return fmt.Errorf("seed platform org: %w", err)
	}

	// Startup backfill (M7.W2): ensure base platform-resource rows for
	// pre-existing tenants. Idempotent and best-effort — a transient failure
	// must not crashloop the control plane; the next boot retries.
	if orgs, err := svc.ListTenants(ctx); err != nil {
		slog.Error("platform resources backfill: list tenants", "error", err)
	} else {
		for _, org := range orgs {
			if err := platformResourcesSvc.EnsureBaseResources(ctx, &org); err != nil {
				slog.Error("platform resources backfill failed", "org", org.Slug, "error", err)
			}
			// Retire keycloak-client rows stuck in reconciling from before the
			// MarkProvisioned wiring (registration now marks them directly).
			if err := platformResourcesSvc.BackfillServerProvisioned(ctx, &org, idp); err != nil {
				slog.Error("platform resources server-provisioned backfill failed", "org", org.Slug, "error", err)
			}
		}
	}

	// Platform group sync (M1.W2, ADR-0003): Keycloak realm group →
	// platform:inari org_creator tuples. Single writer for those tuples.
	platformSync := authz.NewPlatformGroupSync(fgaInvalidating, idp, cfg.PlatformAdminGroup).
		WithReconciliationMetrics(metrics.AuthorizationMetrics{})

	// Pure membership sync updates only Keycloak/PostgreSQL current state. The
	// IAM projector is the sole writer of team membership relationships.
	teamRefs := authz.TeamGroupListerFunc(func(ctx context.Context) ([]authz.TeamGroupRef, error) {
		teams, err := svc.ListActiveTeams(ctx)
		if err != nil {
			return nil, err
		}
		refs := make([]authz.TeamGroupRef, 0, len(teams))
		for _, team := range teams {
			refs = append(refs, authz.TeamGroupRef{TeamID: team.ID, OrgID: team.OrgID, GroupPath: team.KeycloakGroupPath})
		}
		return refs, nil
	})
	teamSync := authz.NewPureOrgTeamSync(idp, teamRefs, svc).
		WithReconciliationMetrics(metrics.AuthorizationMetrics{})

	registry := clusterregistry.NewService(database, idp, clusterregistry.NewStore(), auditStore,
		cfg.RegistrationTokenTTL, cfg.EnrollmentApprovalRequired).
		WithLimitEvaluator(limitEvaluator).
		WithMeteringEventEmitter(meteringEmitter)
	invStore := inventory.NewStore()
	registry.WithInstanceLister(clusterregistry.InstanceListerFunc(func(ctx context.Context, orgID, clusterID string) ([]types.ResourceInstance, error) {
		return invStore.List(ctx, database.Pool, orgID, inventory.ListFilters{ClusterID: clusterID})
	}))
	capsStore := capabilities.NewStore()
	// ESO delivery wiring: the Vault writer pushes the per-cluster OIDC
	// client secret at registration; the agent Helm chart renders the
	// matching ExternalSecret (pull, never push).
	var secretWriter secrets.Writer
	if cfg.VaultAddr != "" {
		switch cfg.VaultAuthMethod {
		case "kubernetes":
			if cfg.VaultK8sRole == "" {
				log.Warn("INARI_VAULT_AUTH_METHOD=kubernetes requires INARI_VAULT_K8S_ROLE: cluster registration will fail with pending_secret_delivery")
			} else {
				secretWriter = secrets.NewVaultWriterKubernetes(cfg.VaultAddr, cfg.VaultKVMount,
					cfg.VaultK8sRole, cfg.VaultK8sAuthPath, cfg.VaultK8sTokenPath)
			}
		default:
			secretWriter = secrets.NewVaultWriter(cfg.VaultAddr, cfg.VaultToken, cfg.VaultKVMount)
		}
	} else {
		log.Warn("INARI_VAULT_ADDR unset: cluster registration will fail with pending_secret_delivery")
	}
	agentParams := tenantzonefactory.AgentInstallParams{
		ImageRepo:      cfg.AgentImageRepo,
		GatewayAddress: cfg.AgentGatewayAddress,
		Version:        cfg.AgentRecommendedVersion,
		FloatLatest:    cfg.AgentFloatLatest,
		ESOSecretStore: cfg.ESOSecretStore,
		ESOSecretKey:   "client-secret",
		ESOSecretName:  "inari-agent-oidc-client",
	}
	caps := capabilities.NewService(database, capsStore, auditStore).
		WithMetrics(metrics.CapabilityMetrics{})
	agentGWCfg := agentgateway.Config{
		OIDCIssuerURL:           cfg.OIDCIssuerURL,
		ESOSecretStore:          cfg.ESOSecretStore,
		ESOSecretNamespace:      cfg.ESOSecretNamespace,
		CurrentAgentVersion:     cfg.CurrentAgentVersion,
		AgentSupportedRange:     cfg.AgentSupportedRange,
		AgentRecommendedVersion: cfg.AgentRecommendedVersion,
		InstanceID:              instanceID,
		SessionTTL:              cfg.AgentSessionTTL,
		SessionRenewInterval:    cfg.AgentSessionRenewInterval,
		SessionRenewJitter:      cfg.AgentSessionRenewJitter,
		ListenerReconnectMax:    cfg.AgentListenerReconnectMax,
		CommandRetryAfter:       cfg.AgentCommandRetryAfter,
		CommandPollInterval:     cfg.AgentCommandPollInterval,
		CommandPollJitter:       cfg.AgentCommandPollJitter,
		CommandAckFallback:      cfg.AgentCommandAckFallback,
		PingInterval:            cfg.AgentPingInterval,
		StreamMaxRecvBytes:      cfg.AgentStreamMaxRecvBytes,
	}
	agentMetrics := metrics.NewAgentGatewayMetrics(sessionMetrics)
	gateway := agentgateway.NewGateway(database, registry, idp, caps, auditStore, agentGWCfg).
		WithMetrics(agentMetrics).
		WithSecretWriter(secretWriter).WithPlatformResources(platformResourcesSvc).
		WithBaselineRepoLookup(baselineRepoLookupAdapter{store: inventory.NewStore(), db: database})

	// W3 credential vault (plan §5.8): envelope-encrypted per-user tokens
	// for InvokeAction, redeemed once by agents via AgentCredentials. The
	// KEK comes from a mounted file/env (cryptoenvelope.LoadKEK); when
	// unset the vault is off and raw user tokens on the extension hop fail
	// closed.
	var credVault *agentgateway.CredentialVault
	var extSessions extensionhost.SessionStore
	if kek, err := cryptoenvelope.LoadKEK(); err != nil {
		log.Warn("credential KEK unset: user-credential vault disabled", "reason", err)
	} else {
		v, err := agentgateway.NewCredentialVault(database, kek)
		if err != nil {
			return err
		}
		credVault = v
		gateway.WithCredentialVault(v)
		// oidc-sso-session backing store (W3): same KEK, envelope-encrypted
		// rows in user_extension_sessions.
		ss, err := extensionhost.NewPgSessionStore(database, kek)
		if err != nil {
			return err
		}
		extSessions = ss
		runLeased("agent-credential-sweep", func(lctx context.Context) {
			v.RunSweepLoop(lctx, time.Minute)
		}, log)
	}

	// W4 user git connections (per-user git social login): envelope-encrypted
	// refresh tokens behind a KEK backend (static key file or OpenBao/Vault
	// transit), dedicated GitHub user-OAuth app, single-flight refresh with
	// compromise wipe. Fail-open: when the KEK or app credentials are
	// missing the module is disabled and its routes 501/404.
	userGitSvc, err := buildUserGitService(cfg, database, auditStore, log)
	if err != nil {
		return err
	}

	// M7.W4: the ops reconcile endpoint enqueues platform-cluster resyncs
	// through the durable agent command queue.
	platformResourcesSvc.WithCommandQueue(gateway.Queue()).WithClusterLister(registry).WithTenantResolver(svc)

	sources, admissionVerifier := buildTrustedSourceSyncs(cfg)
	templateSyncs, templateSource := buildTrustedTemplateSyncs(cfg, admissionVerifier)
	sources = append(sources, templateSyncs...)
	catalogSvc := catalog.NewServiceWithSources(database, catalog.NewStore(), capabilities.NewStore(), auditStore, sources).WithAdmissionVerifier(admissionVerifier)
	publicationChecker, err := catalog.NewOpenFGAPublicationChecker(fgaStore)
	if err != nil {
		return err
	}
	semanticCatalog, err := catalog.NewSemanticService(catalogSvc, capsStore, semanticAuthorizer, publicationChecker)
	if err != nil {
		return err
	}
	if err := catalogSvc.ReconcileSourcePolicies(ctx, "catalog", trustedSourceFingerprints(sources, "catalog")); err != nil {
		return fmt.Errorf("reconcile catalog source policies: %w", err)
	}
	if err := catalogSvc.ReconcileSourcePolicies(ctx, "template", trustedSourceFingerprints(sources, "template")); err != nil {
		return fmt.Errorf("reconcile template source policies: %w", err)
	}
	if len(trustedSourceFingerprints(sources, "catalog")) > 0 {
		// Startup sync is best-effort: a transient registry outage must not
		// crashloop the control plane; each source retains its own last-good.
		if n, err := catalogSvc.SyncKind(ctx, "catalog"); err != nil {
			slog.Error("catalog sync failed", "error", err)
		} else {
			slog.Info("catalog sync complete", "packages", n)
		}
		if cfg.CatalogSyncInterval > 0 {
			runLeased("catalog-oci-sync", func(lctx context.Context) {
				runCatalogSyncLoop(lctx, catalogSvc, "catalog", cfg.CatalogSyncInterval)
			}, log)
		}
	}

	if len(trustedSourceFingerprints(sources, "template")) > 0 {
		if n, err := catalogSvc.SyncKind(ctx, "template"); err != nil {
			slog.Error("template sync failed", "error", err)
		} else {
			slog.Info("template sync complete", "templates", n)
		}
		if cfg.TemplateSyncInterval > 0 {
			runLeased("template-oci-sync", func(lctx context.Context) {
				runCatalogSyncLoop(lctx, catalogSvc, "template", cfg.TemplateSyncInterval)
			}, log)
		}
	}

	approvalsSvc := approvals.NewService(database, approvals.NewStore(database), auditStore, catalogSvc).
		WithPlatformChecker(platformAuthorizer).
		WithLimitEvaluator(limitEvaluator)
	semanticApprovals, err := approvals.NewSemanticService(approvalsSvc, semanticAuthorizer)
	if err != nil {
		return err
	}
	iamSvc.WithApplyApprovalGate(semanticApprovals)
	runLeased("approvals-expiry", func(lctx context.Context) {
		approvalsSvc.RunExpiryLoop(lctx, time.Minute)
	}, log)

	// Tenant deletion (ADR-0006): approval-gated, resumable teardown state
	// machine. ModelV2 projection cleanup is a synchronous Deleter step;
	// the clusterregistry provides the force-revoke seam.
	tenantDeleter := tenancy.NewSemanticDeleter(database, idp, tenancy.NewStore(), auditStore, iamReprojection, registry, log)
	svc.WithDeletionApprovalGate(deletionApprovalGate{approvalsSvc}).WithDeleter(tenantDeleter.WithOrgCache(orgCache))
	// Lease-gated: the resume scan runs once per lease acquisition (so a
	// failover re-scans and picks up crashed teardowns), then the leader
	// holds the lease idle to keep non-leaders out.
	runLeased("tenant-deletion-resume", func(lctx context.Context) {
		tenantDeleter.ResumePendingDeletions(lctx)
		<-lctx.Done()
	}, log)

	inventorySvc := inventory.NewService(database, inventory.NewStore(), auditStore, catalogSvc).
		WithMetrics(metrics.InventoryMetrics{})

	// Platform resources (M7): the composite status sink routes platform CRD
	// updates to platformresources and everything else to the inventory.
	gateway.SetStatusSink(statusSinkRouter{inv: inventorySvc, plat: platformResourcesSvc})
	gateway.SetInstanceFailureSink(inventorySvc)

	git, err := buildGitResolver(cfg, database)
	if err != nil {
		return err
	}
	// W5 model C: per-user OAuth resolution (user-attributed git writes).
	// Wired onto the github App resolver when both the github backend and
	// the W4 user-git module are enabled; otherwise ForUser fails closed.
	if ghResolver, ok := git.(*gitgithub.Resolver); ok && userGitSvc != nil {
		userResolver, err := gitgithub.NewUserResolver(gitgithub.UserResolverConfig{
			Tokens:          userGitSvc,
			Lookup:          userGitLookup(userGitSvc),
			AllowedAPIBases: cfg.UserGitAPIBaseAllowlist,
			OnResolved:      gitAuthAuditHook(database),
		})
		if err != nil {
			return err
		}
		ghResolver.User = userResolver
	}
	// Modules that address repos directly (scaffold, TZF) resolve
	// credentials per repo via the platform app.
	gitPerRepo := gitprovider.PerRepo{R: git}
	if cfg.PlatformGitOpsRepo != "" {
		platformResourcesSvc.WithGitOps(cfg.PlatformGitOpsRepo, gitPerRepo)
	}
	resourceTargetStore := resourcetargets.NewStore()
	resourceTargetsBase := resourcetargets.NewService(database, resourceTargetStore, resourcetargets.DefaultRegistry(), nil, auditStore,
		resourcetargets.Sources{Clusters: registry, Inventory: invStore, Capabilities: capsStore, Teams: svc})
	resourceTargetsSvc, err := resourcetargets.NewSemanticService(resourceTargetsBase, semanticAuthorizer)
	if err != nil {
		return err
	}

	orchestratorBase := orchestrator.NewService(database, invStore, catalogSvc, registry,
		approvalsSvc, gateway.Queue(), git, auditStore)
	orchestratorBase.WithResourceTargets(resourceTargetsSvc)

	// Multi-repo GitOps registry (Feature A): team-filtered repo CRUD with
	// guarded unregister, over the same inventory store + a repo-aware git
	// resolver (per-repo BYO when present, otherwise the platform app).
	repoResolver := gitprovider.NewRepoResolver(repoStoreAdapter{invStore, database}, git)
	gitReposSvc := gitrepos.NewService(invStore, repoResolver, gateway.Queue(), auditStore, database)

	// M4 git webhook ingress (parent plan §9 risk #1): per-repo hook
	// secrets live in the credential vault (0028 envelope); registration
	// provisions the provider hook (EnsureWebhook) when a public base URL
	// is configured; signed deliveries are verified, normalized, and
	// appended to the outbox. The ingress works without the base URL
	// (hooks may predate it); provisioning does not. KEK unset disables
	// both, matching the other vault consumers.
	var webhookIngress *gitwebhook.Ingress
	if kek, err := cryptoenvelope.LoadKEK(); err != nil {
		log.Warn("credential KEK unset: git webhook ingress disabled", "reason", err)
	} else {
		secretStore, err := gitwebhook.NewSecretStore(kek, invStore)
		if err != nil {
			return err
		}
		if cfg.WebhookBaseURL != "" {
			gitReposSvc.WithWebhookProvisioner(gitwebhook.NewProvisioner(secretStore, cfg.WebhookBaseURL))
			// Repos created outside gitrepos.Register (TZF/effective-config
			// baseline upserts), pre-webhook rows, and failed
			// registration-time provisions get their hooks from the
			// leader-leased sweeper — without one, PR-policy workloads on
			// those repos could never be finalized post-merge.
			runLeased("git-webhook-reconcile", func(lctx context.Context) {
				gitReposSvc.RunWebhookReconcileLoop(lctx, cfg.WebhookReconcileInterval)
			}, log)
		} else {
			log.Warn("INARI_WEBHOOK_BASE_URL unset: webhook hook provisioning disabled (ingress still active)")
		}
		webhookIngress = gitwebhook.NewIngress(database.Pool, invStore, secretStore, outboxAppender{})
	}
	// Writers resolve their target repo through the registry (Feature A):
	// deploy/update/delete honor the repoId selector / recorded repo.
	orchestratorBase.WithRepoResolver(repoResolver)

	// First-class addons (Feature C): discover → adopt → update over the
	// source-agnostic renderer, committed per repo policy and registered
	// with the tenant ArgoCD via the agent queue.
	addonsSvc := addons.NewService(database, invStore, catalogSvc, registry, repoResolver, gateway.Queue(), auditStore)
	gateway.SetAddonDiscoverySink(addonsSvc)

	// Cluster Dex fan-out (operator sunset Phase 2, decision D5): the
	// server-rendered replacement for the ClusterDex CR/controller. The
	// reconciler (outbox consumer below) re-renders the dex +
	// argocd-config ApplicationSets per baseline repo on cluster/team/RBAC
	// events and delivers per-cluster views via the agent bridge.
	clusterDexSvc := clusterdex.NewService(database, clusterdex.Config{
		DexChartVersion:      cfg.DexChartVersion,
		DexImage:             cfg.DexImage,
		PlatformChartRepoURL: cfg.PlatformChartRepoURL,
		PlatformChartName:    cfg.PlatformChartName,
		PlatformChartVersion: cfg.PlatformChartVersion,
		ESOSecretStore:       cfg.ESOSecretStore,
	}, registry, svc, clusterAccessSvc, invStore, invStore, repoResolver, gateway.Queue(), auditStore, log)
	gateway.WithFeatureFlags(flagResolver)

	cloudAccountsSvc := cloudaccounts.NewService(database, cloudaccounts.NewStore(), auditStore, cloudaccounts.NewSTSValidator()).
		WithLimitEvaluator(limitEvaluator)

	notificationsStore := notifications.NewStore(notificationCipher)
	notificationsSvc := notifications.NewService(database, notificationsStore, auditStore,
		notifications.NewSlackSender(nil), notifications.NewWebhookSender(nil)).
		WithLimitEvaluator(limitEvaluator)

	policySvc := policyservice.NewService(database, policyservice.NewStore(),
		policyservice.NewOPAEvaluator(), registry, gateway.Queue(), auditStore).
		WithLimitEvaluator(limitEvaluator)
	orchestratorBase.WithPolicyChecker(policyCheckerAdapter{policySvc})
	// REST and every background/approval consumer share this semantic service;
	// no worker falls back to the retired blanket org-permission evaluator.
	orchestratorSvc, err := orchestrator.NewSemanticService(orchestratorBase, semanticAuthorizer, semanticCatalog)
	if err != nil {
		return err
	}

	// Scaffolding / Software Templates (M8, plan §4/§10): template browsing
	// + scaffold run lifecycle API. W3 added the step engine; W4 wires the
	// execution seams: repo creation via the git provider, ArgoCD app
	// registration via the agent queue, component records via the catalog,
	// and maintainer-team binding via tenancy (KC group → DB role → outbox
	// → OpenFGA tuple).
	scaffoldEnvironment := trustedHubEnvironment(cfg)
	scaffoldSvc := scaffold.NewService(database, scaffold.NewStore(), auditStore, catalogSvc,
		scaffold.Config{MaxAttempts: int(cfg.ScaffoldStepMaxAttempts), GitOrg: cfg.ScaffoldGitOrg, Environment: scaffoldEnvironment, RunTTL: cfg.ScaffoldRunTTL}, log)
	if templateSource != nil {
		scaffoldSvc.WithExecEnv(&scaffold.ExecEnv{
			Git:         gitPerRepo,
			GitOrg:      cfg.ScaffoldGitOrg,
			Upsert:      catalogSvc,
			RBAC:        svc,
			Access:      clusterAccessSvc,
			Registrar:   gateway.Queue(),
			Templates:   templateSource,
			Catalog:     catalogSvc,
			Environment: scaffoldEnvironment,
			Tenants:     scaffoldTenantResolver{tenants: svc, clusters: registry},
			Gate:        approvalsSvc,
			GitConfigs:  scaffoldGitConfigResolver{d: database, store: inventory.NewStore()},
			// Feature B (kind: gitops-repo): team-repo registration goes
			// through the repo registry (no attach — the attaching-root-app
			// step owns that git write); root-app attach + team lookup reuse
			// the registry and tenancy services.
			GitRepos: gitReposSvc,
			RootApp:  gitReposSvc,
			Teams:    svc,
			// W6: user-scoped templates resolve the initiating user's
			// connected git identity through the same resolver (model C,
			// ForUser wired above; fails closed otherwise).
			UserGit: git,
		})
		runtime.Go(func(ctx context.Context) {
			scaffoldSvc.RunReconcileLoop(ctx, cfg.ScaffoldReconcileInterval)
		})
	}
	semanticScaffold, err := scaffold.NewSemanticService(scaffoldSvc, semanticCatalog, semanticAuthorizer)
	if err != nil {
		return err
	}

	// DeploymentPlan normalization and readiness are available independently
	// of the external companion renderer. The default gate remains closed and
	// no multi-target renderer or deployed verifier is wired here.
	deploymentPlanSvc := deploymentplan.NewService(database, deploymentplan.NewSQLStore(database)).
		WithDependencies(catalogSvc, resourceTargetsSvc, &oci.Fetcher{}, deploymentplan.NewExecutor(orchestratorSvc, scaffoldSvc)).
		WithInstances(inventorySvc).
		WithTeams(svc)
	orchestratorSvc.WithDeploymentPlanApprovalHandler(deploymentPlanSvc)

	// Fleet Manager (plan §5.11): owns ClusterSets (policy service consumes
	// them via the SetResolver seam), staged rollouts, agent channels,
	// drift detection and bulk ops.
	fleetSvc := fleetmanager.NewService(database, fleetmanager.NewStore(), auditStore, registry, gateway.Queue()).
		WithGateRequester(approvalsSvc).
		WithBulkSeams(approvalsSvc, policySvc, catalogSvc).
		WithLimitEvaluator(limitEvaluator)
	policySvc.WithSetResolver(fleetSvc)
	runLeased("fleet-advance", func(lctx context.Context) {
		fleetSvc.RunAdvanceLoop(lctx, cfg.FleetAdvanceInterval)
	}, log)
	runLeased("fleet-drift", func(lctx context.Context) {
		fleetSvc.RunDriftLoop(lctx, cfg.DriftSweepInterval)
	}, log)

	// Secret Stores (M6.W4, Settings design §3.2): ESO SecretStore registry.
	// Needs fleetSvc (ClusterSet resolution) and the agent command queue, so
	// it is constructed after the fleet manager.
	secretStoresSvc := secretstores.NewService(database, secretstores.NewStore(), auditStore,
		gateway.Queue(), registry, fleetSvc)
	gateway.WithSecretStoreLookup(secretStoresSvc)

	// Extension Host (plan §5.8): plugin registry + authenticated reverse
	// proxy for verified sidecars.
	contractPolicy, err := extensionhost.NewContractPolicy(cfg.SupportedPluginContracts, cfg.SupportedUIHostAPIs)
	if err != nil {
		return fmt.Errorf("extension contract policy: %w", err)
	}
	extSvc := extensionhost.NewService(database, extensionhost.NewStore(), auditStore).
		WithContractPolicy(contractPolicy).
		WithExtensionClientManager(idp, cfg.ExtensionGatewayAudience)
	// Tunnel authentication (ADR-0008): extension backends present
	// client_credentials JWTs minted for their own ext-<name> client; the
	// validator is pinned to the gateway audience.
	extValidator, err := authn.NewOIDCValidator(ctx, cfg.OIDCIssuerURL, cfg.ExtensionGatewayAudience)
	if err != nil {
		return err
	}
	extAuth := extensionhost.NewTunnelAuthenticator(extSvc, extValidator)
	// UI extension remotes (§5.8): the control plane serves remoteEntry.js
	// itself; OCI sources are cosign-verified when
	// INARI_UI_EXTENSION_VERIFY=true (same trust model as template OCI).
	remoteEntries := &extensionhost.RemoteEntryFetcher{}
	if cfg.UiExtensionVerify {
		remoteEntries.Verifier = &scaffold.CosignVerifier{
			CertIdentityRegexp:   cfg.UiExtensionCosignIdentity,
			CertOidcIssuerRegexp: cfg.UiExtensionCosignIssuer,
		}
	}
	extProxy, err := extensionhost.NewSemanticProxy(extSvc, validator, semanticAuthorizer)
	if err != nil {
		return err
	}
	// W2 extension auth model (plan §5.8): per-request RFC 8693 exchange of
	// the caller's token into the extension's declared downstream audience,
	// authenticating as the ext-<name> client (secret read via the admin API
	// at exchange time, never persisted). The oidc-sso-session store is the
	// envelope-encrypted Postgres store built with the credential vault; when
	// no KEK is configured it is nil and declaring extensions fail closed
	// with re-auth.
	extExchanger := extensionhost.NewKeycloakExchanger(cfg.OIDCIssuerURL, idp)
	extProxy.WithAuthModel(extensionhost.NewAuthModel(extExchanger, extSessions))
	extUiAssets := extensionhost.NewUiAssetServer(extSvc, svc, remoteEntries)

	// Tenant Zone Factory (plan §5.12): fake AWS/Crossplane backends by
	// default (the M3 acceptance layer); the SDK impl requires
	// INARI_TZF_AWS_MODE=aws plus ambient platform credentials.
	tzfEnv := &tenantzonefactory.Env{
		AWS:          tenantzonefactory.NewFakeOrganizations(),
		Bootstrap:    tenantzonefactory.NewFakeTrustBootstrap(),
		Prov:         tenantzonefactory.NewFakeProvisioner(),
		MgmtAccounts: cloudAccountsSvc,
		Config: tenantzonefactory.Config{
			ApprovalRequired: cfg.TZFApprovalRequired,
			AccountQuota:     int(cfg.TZFAccountQuota),
			AllowedRegions:   cfg.TZFAllowedRegions,
			AllowedTiers:     cfg.TZFAllowedTiers,
			RequiredTags:     cfg.TZFRequiredTags,
			IssuerURL:        cfg.OIDCIssuerURL,
			MaxAttempts:      int(cfg.TZFStepMaxAttempts),
		},
	}
	if cfg.TZFAWSMode == "aws" {
		org, err := tenantzonefactory.NewAWSOrganizations(ctx)
		if err != nil {
			return fmt.Errorf("tzf aws mode: %w", err)
		}
		boot, err := tenantzonefactory.NewAWSTrustBootstrap(ctx)
		if err != nil {
			return fmt.Errorf("tzf aws mode: %w", err)
		}
		tzfEnv.AWS = org
		tzfEnv.Bootstrap = boot
		log.Info("tenant zone factory using AWS SDK backends")
	}
	var zoneLimitsProjection planlimits.LimitsProjection
	if cfg.PlanLimitsProvider == "keycloak" {
		zoneLimitsProjection = planlimits.NewKeycloakProjection(idp, idp)
	}
	tzfEnv.Wiring = &tenantzonefactory.ModuleWiring{
		Tenants: svc, IDP: idp, Clusters: registry, Accounts: cloudAccountsSvc,
		Git:                gitPerRepo,
		BaselineRepos:      baselineReposAdapter{invStore, database},
		PlatformResources:  platformResourcesSvc,
		PlatformGitOpsRepo: cfg.PlatformGitOpsRepo,
		Agent:              agentParams,
		LimitEvaluator:     limitEvaluator,
		LimitsProjection:   zoneLimitsProjection,
	}
	tzfEnv.Clusters = tzfClusterLifecycle{registry}
	tzfSvc := tenantzonefactory.NewService(database, tenantzonefactory.NewStore(), auditStore, tzfEnv, approvalsSvc, log).
		WithLimitEvaluator(limitEvaluator)
	runLeased("tzf-reconcile", func(lctx context.Context) {
		tzfSvc.RunReconcileLoop(lctx, cfg.TZFReconcileInterval)
	}, log)

	nativeRBAC, err := rbacmaterialize.NewSemanticHandler(svc, registry, clusterAccessSvc, gitprovider.PerRepo{R: git}, log)
	if err != nil {
		return err
	}
	nativeRBAC = nativeRBAC.WithStateRepoOrg(cfg.GitStateRepoOrg).
		WithClusterGitRepos(rbacmaterialize.NewInventoryClusterGitRepos(database, inventory.NewStore()))

	// PostgreSQL outbox workers (ADR-0020): each registered handler has durable
	// per-handler delivery state. Constructed after every handler exists so the
	// worker set is never mutated while Run loops.
	worker, err := audit.NewWorker(ctx, database, cfg.OutboxPollInterval,
		buildOutboxHandlers(outboxHandlerDeps{
			reprojection: iamReprojection, nativeRBAC: nativeRBAC,
			iamApprovalResume: iam.NewApprovalResumeHandler(iamSvc, approvalsSvc),
			notifications:     notificationsSvc, orchestrator: orchestratorSvc,
			approvals: approvalsSvc, policy: policySvc, tzf: tzfSvc,
			tenants: svc, tenantDeleter: tenantDeleter, fleet: fleetSvc,
			scaffold: scaffoldSvc, addons: addonsSvc, clusterDex: clusterDexSvc,
			flags: flagResolver, git: git, database: database, log: log,
		}),
		audit.WithWorkerBatch(cfg.OutboxWorkerBatch),
		audit.WithWorkerLease(cfg.OutboxClaimLease),
		audit.WithWorkerListener(cfg.OutboxListenerEnabled),
		audit.WithWorkerRetryBounds(cfg.OutboxRetryMin, cfg.OutboxRetryMax),
		audit.WithWorkerMetrics(metrics.OutboxMetrics{}),
	)
	if err != nil {
		return err
	}
	flagSvc := featureflags.NewService(database, flagStore, auditStore, cacheBackend, cfg.CacheBackend)
	verificationStore := verification.NewStore()
	verificationSvc := verification.NewService(database, verificationStore, catalogSvc, invStore, resourceTargetsSvc, auditStore)
	verificationSvc.WithObservabilityConsumer(deploymentPlanSvc)
	orchestratorSvc.WithPromotionGate(verificationSvc)
	verificationSvc.WithPromoter(orchestratorSvc)
	gateway.SetVerificationSink(verificationSvc)

	nonOutboxSchedule := retention.ScheduleConfig{
		Interval:         cfg.OutboxRetentionInterval,
		Jitter:           cfg.NonOutboxRetentionJitter,
		Batch:            cfg.NonOutboxRetentionBatch,
		MaxBatchesPerRun: cfg.NonOutboxRetentionMaxBatches,
		ReplayHorizon:    cfg.OutboxRetentionAge,
		NotificationAge:  cfg.NotificationRetentionAge,
	}
	if cfg.AuditHotRetentionAge > 0 || cfg.AuditArchiveRetentionAge > 0 {
		nonOutboxSchedule.Audit = &retention.AuditPolicy{
			HotRetention:     cfg.AuditHotRetentionAge,
			ArchiveRetention: cfg.AuditArchiveRetentionAge,
		}
	}
	nonOutboxRunner, err := retention.NewRunner(nonOutboxSchedule, retention.Dependencies{
		Database: database, Leaser: leaser, Logger: log,
		Notifications: notificationsStore,
		Verification:  verificationStore,
		Audit:         auditStore,
		Adoption:      adoptionRetentionAdapter{store: adoptionStore, detailRetention: cfg.AdoptionDetailRetention},
		Intents:       tenantStore,
	})
	if err != nil {
		return err
	}

	runtime.Go(func(ctx context.Context) {
		runInitialAuthorization(ctx, initialGate, authzRebuilder, cfg.AuthzInitialRetryInterval, log, func() {
			runLeased("authz-platform-group-sync", func(lctx context.Context) {
				platformSync.Run(lctx, cfg.PlatformGroupSyncInterval)
			}, log)
			runLeased("authz-org-team-sync", func(lctx context.Context) {
				teamSync.Run(lctx, cfg.OrgGroupSyncInterval)
			}, log)
			runtime.Go(func(ctx context.Context) {
				worker.Run(ctx)
			})
			runtime.Go(func(ctx context.Context) {
				leaderlease.Run(ctx, leaser, "outbox-retention", func(lctx context.Context) {
					runOutboxRetention(lctx, worker, cfg, log)
				}, log)
			})
			runtime.Go(func(ctx context.Context) {
				nonOutboxRunner.Run(ctx)
			})
			runtime.Go(func(ctx context.Context) {
				leaderlease.Run(ctx, leaser, "adoption-aggregation", func(lctx context.Context) {
					adoptionRunner.Run(lctx)
				}, log)
			})
			runtime.Go(func(ctx context.Context) {
				leaderlease.Run(ctx, leaser, "keycloak-lifecycle-intents", func(lctx context.Context) {
					runKeycloakIntentReconciliation(lctx, svc, instanceID, cfg.KeycloakIntentReconcileInterval, log)
				}, log)
			})
		}, keycloakSecurityGate.Validate)
	})

	router, api := httpserver.NewRouter(log, validator,
		httpserver.NewCompositeReadiness(database, fgaStore, initialGate, keycloakSecurityGate))
	// Metrics are served only by the dedicated private listener below. The
	// application router never registers /metrics, and its OpenAPI surface is unchanged.
	// REST route registration is shared with cmd/export-openapi via
	// restsurface.Register so the published OpenAPI spec can never drift
	// from the served surface. Handlers are constructed inside Register.
	restsurface.Register(api, restsurface.Deps{
		Tenancy:          svc,
		Authz:            platformAuthorizer,
		Semantic:         semanticAuthorizer,
		IAM:              iamSvc,
		IAMEffective:     iamSvc,
		ClusterAccess:    clusterAccessSvc,
		CatalogSemantic:  semanticCatalog,
		ScaffoldSemantic: semanticScaffold,
		Clusters:         registry,
		CapabilitiesLister: clusterregistry.CapabilitiesListerFunc(func(ctx context.Context, clusterID string) ([]types.Capability, error) {
			return capsStore.List(ctx, database.Pool, clusterID)
		}),
		Catalog:           catalogSvc,
		Approvals:         semanticApprovals,
		Inventory:         inventorySvc,
		PlatformResources: platformResourcesSvc,
		Orchestrator:      orchestratorSvc,
		Verification:      verificationSvc,
		GitRepos:          gitReposSvc,
		ResourceTargets:   resourceTargetsSvc,
		DeploymentPlans:   deploymentPlanSvc,
		GitWebhook:        webhookIngress,
		Addons:            addonsSvc,
		CloudAccounts:     cloudAccountsSvc,
		Notifications:     notificationsSvc,
		Policies:          policySvc,
		Scaffold:          scaffoldSvc,
		TenantZones:       tzfSvc,
		Fleet:             fleetSvc,
		SecretStores:      secretStoresSvc,
		Extensions:        extSvc,
		ExtensionSessions: extSessions,
		UserGit:           userGitSvc,
		DB:                database,
		AuditStore:        auditStore,
		Adoption:          adoptionService,
		Activity:          activityRecorder,
		Rice:              riceStore,
		IdentityScopes:    cfg.IdentityScopes,
		OIDCIssuerURL:     cfg.OIDCIssuerURL,
		AllowedAPIBases:   cfg.GitHubAllowedAPIBases,
		RemoteEntries:     remoteEntries,

		SupportedPluginContracts: cfg.SupportedPluginContracts,
		SupportedUIHostAPIs:      cfg.SupportedUIHostAPIs,
		ServerVersion:            cfg.ServerVersion,

		PlatformAdminGroup:           cfg.PlatformAdminGroup,
		TenantProvisioningIdentities: cfg.TenantProvisioningIdentities,
		AuditServiceIdentities:       cfg.AuditServiceIdentities,

		// Feature A repo-write enforcement (decision 5b): team-scope repos
		// are writable by owning-team members; platform repos by settings-write.
		OrchestratorTeams:     svc,
		OrchestratorRepos:     repoStoreAdapter{invStore, database},
		OrchestratorInstances: instanceGetterAdapter{invStore, database},

		AgentSupportedRange:     cfg.AgentSupportedRange,
		AgentCurrentVersion:     cfg.CurrentAgentVersion,
		AgentRecommendedVersion: cfg.AgentRecommendedVersion,

		// Kubectl gateway (plan §7.2): access-info/kubeconfig surface; the
		// liveness reader consumes the kubeproxy-written heartbeat rows.
		KubeproxyPublicURL: cfg.KubeproxyPublicURL,
		AccessFlags:        flagResolver,
		TunnelLiveness:     kubeproxy.NewLivenessReader(database.Pool, cfg.TunnelHeartbeatFreshness),

		FeatureFlags:            flagSvc,
		FeatureFlagsResolver:    flagResolver,
		FeatureFlagEnvOverrides: flagEnvOverrides,
	})

	// Agent-facing Connect-RPC services mount on chi directly, outside the
	// huma bearer middleware: registration is token-authenticated, the event
	// stream authenticates via its own interceptor (cluster_id claim).
	agentRPC := connect.NewServer(metrics.ConnectResultInterceptor(), agentgateway.ObservationInterceptor(agentMetrics))
	agentv1connect.RegisterRegistrationServiceHandler(agentRPC, gateway)
	authedAgentRPC := connect.NewServer(metrics.ConnectResultInterceptor(), agentgateway.ObservationInterceptor(agentMetrics), agentgateway.AuthInterceptor(validator))
	agentv1connect.RegisterEventStreamServiceHandler(authedAgentRPC, gateway)
	if credVault != nil {
		agentv1connect.RegisterAgentCredentialsServiceHandler(authedAgentRPC,
			agentgateway.NewCredentialsHandler(credVault))
	}
	// Mount on a plain ServeMux first: chi only treats "*" as a wildcard in
	// the final path segment, and connecthttp.Mount registers exact
	// procedure patterns plus service-prefix unknown-method handlers.
	rpcMux := http.NewServeMux()
	connecthttp.Mount(rpcMux, agentRPC, agentGWCfg.MountOptions()...)
	connecthttp.Mount(rpcMux, authedAgentRPC, agentGWCfg.MountOptions()...)
	router.Handle("/"+agentv1connect.RegistrationServiceName+"/*", rpcMux)
	router.Handle("/"+agentv1connect.EventStreamServiceName+"/*", rpcMux)
	router.Handle("/"+agentv1connect.AgentCredentialsServiceName+"/*", rpcMux)

	// Extension-gateway tunnel (plan §5.8): the generated inari.extensions.v1
	// service invokes imperative actions on tenant clusters, authenticated by
	// per-extension identity (ADR-0008).
	if svc := gateway.ExtensionInvokeService(extAuth, 0); svc != nil {
		extensionRPC := connect.NewServer(metrics.ConnectResultInterceptor())
		extensionsv1connect.RegisterAgentGatewayHandler(extensionRPC, svc)
		connecthttp.Mount(rpcMux, extensionRPC, agentGWCfg.MountOptions()...)
		router.Handle("/"+extensionsv1connect.AgentGatewayName+"/*", rpcMux)
		log.Info("extension gateway tunnel enabled", "path", extensionsv1connect.AgentGatewayInvokeActionProcedure)
	}

	// Extension proxy: wildcard path mounted on chi directly; the proxy runs
	// its own token validation + FGA invoke check before forwarding to the
	// verified sidecar (plan §5.8).
	extProxy.Mount(router)
	extUiAssets.Mount(router)

	// Unencrypted HTTP/2 (h2c) so Connect-RPC streaming works without TLS
	// termination in front (agents may dial directly in dev). HTTP/1.1 stays
	// enabled for REST clients, browsers and health checks.
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)

	srv := &http.Server{
		Addr:    cfg.HTTPAddr,
		Handler: router,
		// No ReadHeaderTimeout: with h2c bidi streams (agent EventStream) a
		// header deadline propagates to the stream and kills long-lived
		// connections at the timeout. Timeouts belong at the LB/proxy layer.
		Protocols: protocols,
	}
	metricsServer := &http.Server{
		Addr:              cfg.MetricsAddr,
		Handler:           metricsHandler,
		ReadHeaderTimeout: 5 * time.Second,
	}
	gateway.Run(runtime.Context())
	errCh := make(chan error, 2)
	go func() {
		log.Info("listening", "addr", cfg.HTTPAddr)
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

	return waitForServerAndShutdown(ctx, srv, metricsServer, metricsShutdown, gateway, runtime, errCh, cfg.ShutdownTimeout, shutdownDrainDelay)
}

// shutdownDrainDelay lets endpoint controllers observe the Terminating pod and
// stop routing before the listener closes. The distroless image has no shell
// for a preStop sleep, so the binary owns this part of the rollout lifecycle.
const shutdownDrainDelay = 5 * time.Second

// deletionApprovalGate adapts approvals.Service to the tenancy
// DeletionApprovalGate seam (tenancy cannot import approvals — cycle).
type deletionApprovalGate struct{ svc *approvals.Service }

func (g deletionApprovalGate) RequestLifecycleApproval(ctx context.Context, orgID, action, requester string, approvalCtx json.RawMessage) (string, error) {
	req, err := g.svc.RequestLifecycleApproval(ctx, approvals.LifecycleApprovalInput{
		OrgID: orgID, Action: action, Requester: requester, Context: approvalCtx,
	})
	if err != nil {
		return "", err
	}
	return req.ID, nil
}

func trustedHubEnvironment(cfg *config.Config) trustedsource.Environment {
	if cfg.TrustedSources != nil && cfg.TrustedSources.Environment != "" {
		return cfg.TrustedSources.Environment
	}
	return trustedsource.EnvironmentProduction
}

func buildTrustedSourceSyncs(cfg *config.Config) ([]catalog.SourceSync, *artifactadmission.Verifier) {
	if cfg.TrustedSources == nil {
		return nil, nil
	}
	backend := artifactadmission.NewCosignBackend(&oci.Fetcher{})
	verifier := artifactadmission.NewVerifier(backend)
	if cfg.TrustedSources.Catalog == nil {
		return nil, verifier
	}
	var out []catalog.SourceSync
	environment := trustedHubEnvironment(cfg)
	for _, source := range cfg.TrustedSources.Catalog.Sources {
		out = append(out, catalog.SourceSync{
			Kind: "catalog", Source: source,
			Puller: &catalog.RegistryPuller{IndexRef: source.IndexRef, Source: source, Verifier: verifier, Environment: environment},
		})
	}
	return out, verifier
}

func buildTrustedTemplateSyncs(cfg *config.Config, verifier *artifactadmission.Verifier) ([]catalog.SourceSync, *scaffold.MultiTemplateSource) {
	if cfg.TrustedSources == nil || cfg.TrustedSources.Template == nil {
		return nil, nil
	}
	var syncs []catalog.SourceSync
	multi := &scaffold.MultiTemplateSource{}
	environment := trustedHubEnvironment(cfg)
	for _, source := range cfg.TrustedSources.Template.Sources {
		registrySource := &scaffold.RegistryTemplateSource{
			IndexRef: source.IndexRef, Source: source, Verifier: verifier,
			CacheDir: cfg.ScaffoldTemplateCacheDir, Environment: environment,
		}
		multi.Sources = append(multi.Sources, registrySource)
		syncs = append(syncs, catalog.SourceSync{
			Kind: "template", Source: source,
			Puller: scaffold.CatalogTemplatePuller{RegistryTemplateSource: registrySource},
		})
	}
	return syncs, multi
}

func trustedSourceFingerprints(sources []catalog.SourceSync, kind string) map[string]string {
	out := map[string]string{}
	for _, sourceSync := range sources {
		if sourceSync.Kind != kind {
			continue
		}
		fingerprint, err := (&trustedsource.File{}).Fingerprint(sourceSync.Source)
		if err == nil {
			out[sourceSync.Source.ID] = fingerprint
		}
	}
	return out
}

// runCatalogSyncLoop re-pulls one source kind on the configured interval.
// Individual failures are logged and retried next tick without discarding
// another source's last-good generation.
func runCatalogSyncLoop(ctx context.Context, svc *catalog.Service, kind string, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if n, err := svc.SyncKind(ctx, kind); err != nil {
				slog.Error("catalog sync failed", "kind", kind, "error", err)
			} else {
				slog.Info("catalog sync complete", "kind", kind, "packages", n)
			}
		}
	}
}
