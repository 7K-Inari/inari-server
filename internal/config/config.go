// Package config loads layered configuration: defaults < env (INARI_*).
package config

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	extensionv1 "github.com/7K-Inari/inari-api/contract/extension/v1"
	trustedsource "github.com/7K-Inari/inari-api/contract/trustedsource/v1"
	"github.com/7K-Inari/inari-server/internal/buildinfo"
	"github.com/blang/semver"
)

// ServiceScopes is one entry of the read-only identity scopes catalog: the
// audiences/scope names tenant OIDC clients may request (plan §5.4, Settings
// design §3.1).
type ServiceScopes struct {
	Audience string   `json:"audience"`
	Scopes   []string `json:"scopes"`
}

// DefaultIdentityScopes is the built-in scopes catalog used when
// INARI_IDENTITY_SCOPES is unset.
var DefaultIdentityScopes = []ServiceScopes{
	{Audience: "inari-server", Scopes: []string{"read", "write"}},
	{Audience: "inari-agent-gateway", Scopes: []string{"connect"}},
	{Audience: "inari-catalog", Scopes: []string{"read", "deploy"}},
	// kubectl access via kubelogin (plan §5.4, §7.2): the per-tenant
	// org-<slug>-kubectl client requests this audience.
	{Audience: "kubernetes", Scopes: []string{"cluster"}},
}

type Config struct {
	HTTPAddr             string
	LogLevel             string
	LogFormat            string
	DatabaseURL          string
	OIDCIssuerURL        string
	OIDCClientID         string
	KeycloakBaseURL      string
	KeycloakRealm        string
	KeycloakClientID     string
	KeycloakClientSecret string
	PlanLimitsProvider   string
	PlanLimitsCacheTTL   time.Duration
	PlanLimitsUpgradeURL string
	MeteringEmitter      string
	// TenantProvisioningIdentities maps allowed OAuth client IDs to exact
	// Keycloak service-account subjects. Empty disables actor-free creation.
	TenantProvisioningIdentities map[string]string
	// AuditServiceIdentities maps exact OAuth client/subject pairs allowed to
	// append and read generic audit events. Empty disables machine audit access.
	AuditServiceIdentities map[string]string
	OpenFGAAPIURL          string
	OpenFGAStoreName       string
	// PlatformAdminGroup is the Keycloak realm group whose members receive
	// platform:inari org_creator tuples (M1; path relative to realm root).
	PlatformAdminGroup string
	// PlatformGroupSyncInterval is the platform group → tuple reconciliation
	// period; it bounds the consistency window for grants/revocations.
	PlatformGroupSyncInterval time.Duration
	// OrgGroupSyncInterval is the org team group → tuple reconciliation
	// period (ADR-0004); it bounds the convergence window for IdP-brokered
	// managed members.
	OrgGroupSyncInterval time.Duration
	OutboxPollInterval   time.Duration
	// NATSURL is the (possibly comma-separated) NATS endpoint list backing
	// the event bus (ADR-0014). REQUIRED — the server refuses to boot
	// without it: the outbox relay publishes to JetStream and handlers are
	// delivered via per-handler durable consumer groups.
	NATSURL string
	// NATSStreamReplicas is the JetStream replica count for the INARI_OUTBOX
	// stream (1 for a single-node bus, 3 for a clustered one).
	NATSStreamReplicas int
	ShutdownTimeout    time.Duration
	// LeaderLeaseTTL is the leader-lease validity period (ADR-0011): it
	// bounds failover of the gated singleton loops when a replica dies
	// without releasing. Renewal runs at TTL/3.
	LeaderLeaseTTL time.Duration

	// Cache layer (internal/cache; ADR-0010): CacheBackend selects "memory"
	// (default, in-process) or "redis" (shared, requires RedisURL). Backs the
	// OpenFGA PEP cache (CachePEPTTL, spike-mandated 1-5s) and the tenant
	// slug→org cache (CacheTenantTTL). All cache failures are fail-open.
	CacheBackend string
	RedisURL     string
	CachePEPTTL  time.Duration
	// CacheTenantTTL bounds staleness of the slug→org cache when the memory
	// backend runs multi-replica (invalidation is process-local there).
	CacheTenantTTL        time.Duration
	CacheMemoryMaxEntries int

	RegistrationTokenTTL       time.Duration
	EnrollmentApprovalRequired bool
	AgentImageRepo             string
	AgentGatewayAddress        string
	// ExtensionGatewayAudience is the audience scope pinned on per-extension
	// Keycloak service-account clients and enforced by the extension-gateway
	// tunnel validator (ADR-0008): only client_credentials JWTs minted for an
	// ext-<name> client with this audience may invoke actions. The interim
	// shared INARI_EXTENSION_GATEWAY_TOKEN was removed (issue #75).
	ExtensionGatewayAudience string
	// Supported extension contract sets and declaration enforcement policy.
	SupportedPluginContracts   []string
	SupportedUIHostAPIs        []string
	ExtensionContractsRequired bool
	ServerVersion              string
	ESOSecretStore             string
	// ESOSecretNamespace overrides the namespace the agent-gateway handshake
	// advertises for the ESO-delivered OIDC client secret (plan §5.3).
	// Empty keeps the agentgateway default (inari-system) — correct for real
	// tenant clusters; the e2e env's agent runs in inari-e2e-agent.
	ESOSecretNamespace string

	// Platform Vault (ESO delivery of per-cluster OIDC client secrets, plan
	// §5.3). Empty VaultAddr disables delivery; registration then fails
	// explicitly (pending_secret_delivery) instead of promising a secret
	// that never arrives.
	VaultAddr    string
	VaultToken   string
	VaultKVMount string
	// VaultAuthMethod selects how the server authenticates to Vault:
	// "token" (static VaultToken, default/back-compat) or "kubernetes"
	// (ServiceAccount JWT login, short-lived tokens, no secret material to
	// distribute or rotate).
	VaultAuthMethod string
	// VaultK8sRole is the Vault Kubernetes-auth role bound to the
	// inari-server ServiceAccount (policy: update on
	// <VaultKVMount>/data/inari/clusters/* only).
	VaultK8sRole string
	// VaultK8sAuthPath is the Vault auth mount for the Kubernetes method
	// (default "kubernetes"); VaultK8sTokenPath overrides the SA JWT path
	// (default the in-pod ServiceAccount token).
	VaultK8sAuthPath  string
	VaultK8sTokenPath string

	// TrustedSourcesFile is the strict catalog.sources/template.sources YAML
	// document. TrustedSources is nil when no external sources are configured.
	TrustedSourcesFile string
	TrustedSources     *trustedsource.File
	// CatalogSyncInterval and TemplateSyncInterval re-sync sources
	// periodically; 0 = startup only. File intervals take precedence over the
	// corresponding operational environment setting.
	CatalogSyncInterval  time.Duration
	TemplateSyncInterval time.Duration
	// GitProvider selects the git backend: "fake" (default, local dev/tests),
	// "github" (GitHub App credentials, §12.1/2 — never PATs), or "local"
	// (filesystem-backed bare repos under GitLocalRoot — real commits for
	// dev/e2e environments without a git host).
	GitProvider             string
	GitLocalRoot            string
	GitHubAppID             int64
	GitHubAppPrivateKeyFile string
	// GitHubInstallationID is DEPRECATED (pinned single-org installs); the
	// platform app's installation is now resolved per tenant at runtime.
	// When set it seeds the installation cache for back-compat.
	GitHubInstallationID int64
	// GitHubAPIBase is the platform app's API base ("": github.com; or a
	// GHE https://<host>/api/v3).
	GitHubAPIBase string
	// GitHubAppSlug builds tenant install links (<web>/apps/<slug>/installations/new).
	GitHubAppSlug         string
	GitHubInstallCacheTTL time.Duration
	// GitHubAllowedAPIBases allowlists tenant BYO apiBase hosts (empty: any https host).
	GitHubAllowedAPIBases []string
	// TenantGitKeyMountRoot is where ESO renders tenant BYO app keys.
	TenantGitKeyMountRoot string
	// WebhookBaseURL is the server's public base URL used when registering
	// per-repo provider webhooks (M4; deliveries POST to
	// <base>/api/v1/webhooks/git/{provider}). Empty disables hook
	// provisioning (local dev); the ingress itself stays enabled as long
	// as the credential KEK is set.
	WebhookBaseURL string
	// WebhookReconcileInterval is how often the leader-leased sweeper
	// provisions webhooks for repos missing one (rows created outside
	// gitrepos.Register, pre-M4 rows, failed registration-time retries).
	WebhookReconcileInterval time.Duration

	// User git connections (W4: per-user git social login). UserGitEnabled
	// gates the whole module; the dedicated GitHub user-OAuth app (client
	// id + mounted secret file — never an inline secret) is distinct from
	// the platform/BYO installation apps above.
	UserGitEnabled                bool
	UserGitGitHubClientID         string
	UserGitGitHubClientSecretFile string
	UserGitGitHubScopes           string
	// UserGitCallbackURL is the public callback URL registered on the app.
	UserGitCallbackURL string
	// UserGitUIReturnURL is where the callback redirects the browser.
	UserGitUIReturnURL string
	// UserGitAPIBaseAllowlist allowlists GHE/self-hosted API base URLs
	// (empty: github.com only).
	UserGitAPIBaseAllowlist []string
	// UserGitKEKBackend selects the DEK-wrapping KEK: "static" (AES-256-GCM
	// key file, dev default) or "transit" (OpenBao/Vault transit engine).
	UserGitKEKBackend       string
	UserGitTransitAddr      string
	UserGitTransitMount     string
	UserGitTransitKeyName   string
	UserGitTransitTokenFile string
	// UserGitStateKeyFile holds the HMAC key signing OAuth states; empty
	// derives it from the GitHub client secret.
	UserGitStateKeyFile    string
	UserGitStateTTL        time.Duration
	UserGitAccessCacheSkew time.Duration

	// Tenant Zone Factory (plan §5.12). TZFAWSMode selects the AWS backend:
	// "fake" (default; deterministic in-memory — the M3 acceptance layer)
	// or "aws" (SDK against a real dev organization when credentials exist).
	TZFAWSMode           string
	TZFApprovalRequired  bool
	TZFAccountQuota      int64
	TZFAllowedRegions    []string
	TZFAllowedTiers      []string
	TZFRequiredTags      []string
	TZFReconcileInterval time.Duration
	TZFStepMaxAttempts   int64

	// Scaffolding / Software Templates (M8, plan §4/§10).
	// ScaffoldGitOrg is the git organization/owner receiving scaffolded
	// repos; ScaffoldRunTTL is the retention for completed/failed runs
	// before they are swept. Trusted template sources are configured only
	// through TrustedSourcesFile.
	ScaffoldReconcileInterval time.Duration
	ScaffoldStepMaxAttempts   int64
	ScaffoldGitOrg            string
	ScaffoldRunTTL            time.Duration
	ScaffoldTemplateCacheDir  string

	// UiExtensionVerify enables cosign keyless signature verification of
	// UI-extension remoteEntry OCI artifacts before the control plane serves
	// them (§5.8/§5.10). Identity/issuer regexps pin the signing workflow.
	UiExtensionVerify         bool
	UiExtensionCosignIdentity string
	UiExtensionCosignIssuer   string

	// PlatformGitOpsRepo is the platform GitOps repository receiving
	// per-tenant CR manifests (tenants/<slug>/, docs/platform-gitops.md);
	// empty disables manifest commits.
	PlatformGitOpsRepo string

	// GitStateRepoOrg is the git owner (org/user) owning the per-tenant
	// <slug>-inari-state repos. Providers that require owner-qualified
	// repos (github) fail on the bare convention; when set, the RBAC
	// materializer's fallback target becomes <org>/<slug>-inari-state.
	// Empty keeps the bare name (fake/local providers).
	GitStateRepoOrg string

	// RBACTeamRepoWrites opts into per-team RBAC repo writes (Feature A):
	// when true, the rbacmaterialize handler additionally commits each
	// team's bindings to teams/<team>/rbac/ in that team's repo. Default
	// false keeps the baseline-only behavior.
	RBACTeamRepoWrites bool

	// M4: Extension Host + Fleet Manager (plan §5.8, §5.11).
	// CurrentAgentVersion is the supported agent version (N); agents at N
	// and N−1 are admitted (§11/5). Legacy fallback policy, superseded by
	// AgentSupportedRange when that is set.
	CurrentAgentVersion string
	// AgentSupportedRange is the platform-declared semver range of
	// supported inari-agent versions (e.g. ">=0.5.0 <0.6.0", sourced from
	// the inari-platform chart's agent.supportedRange via the
	// inari-agent-compat ConfigMap). When set, the handshake skew check
	// evaluates reported versions against this range; when empty, the
	// legacy N/N−1 policy against CurrentAgentVersion applies unchanged.
	AgentSupportedRange string
	// AgentRecommendedVersion is the exact agent version the platform
	// recommends for installs/upgrades (inari-platform agent.recommended).
	// Advertised to agents in the handshake response, surfaced through the
	// cluster registry API, and used to pin Tenant Zone Factory install
	// manifests. Empty means "no recommendation" (installs float latest).
	AgentRecommendedVersion string
	// AgentStreamMaxRecvBytes is the per-message read limit on the
	// agent-facing Connect mounts. Escape hatch only: capability traffic is
	// byte-bounded at the source (the agent chunks CapabilityUpdates to a
	// 2MiB budget), so messages no longer scale with cluster CRD count;
	// see agentgateway.DefaultStreamMaxRecvBytes.
	AgentStreamMaxRecvBytes int
	// AgentFloatLatest is the dev escape hatch: even with
	// AgentRecommendedVersion set, TZF install manifests float on
	// "targetRevision: *" / "image.tag: latest".
	AgentFloatLatest     bool
	FleetAdvanceInterval time.Duration
	DriftSweepInterval   time.Duration

	// IdentityScopes is the read-only catalog of per-service audiences/scopes
	// served at GET /tenants/{org}/identity/scopes (Settings design §3.1).
	IdentityScopes []ServiceScopes

	// Kubectl gateway (plan §7.2). KubeproxyPublicURL is the external base
	// URL of inari-kubeproxy advertised in access-info and used to render
	// gateway kubeconfigs; empty means the gateway is not deployed and
	// access-info reports proxyUrl empty. KubectlAccessEnabled is the
	// kubectl_access.enabled env kill-switch (kill-switch v2): nil = env
	// unset → runtime feature flag wins; non-nil = explicit override that
	// beats any runtime value.
	KubeproxyPublicURL       string
	KubectlAccessEnabled     *bool
	TunnelHeartbeatFreshness time.Duration

	// CacheFlagsTTL bounds staleness of cached runtime feature-flag reads
	// (INARI_CACHE_FLAGS_TTL).
	CacheFlagsTTL time.Duration

	// FlagsProvider selects the optional external OpenFeature backend
	// (INARI_FLAGS_PROVIDER): empty = DB provider only (default); "ofrep" =
	// an OFREP service such as Flipt at FlagsProviderURL
	// (INARI_FLAGS_PROVIDER_URL). Per the ADR-0016 authority rule the
	// external backend may only serve flags registered
	// AuthorityExternalAllowed at platform scope; kill-switches and
	// cluster-scoped evaluation always stay on the DB provider. The data
	// plane (kubeproxy) never uses an external provider.
	FlagsProvider    string
	FlagsProviderURL string

	// Cluster Dex fan-out (operator sunset Phase 2, decision D5;
	// internal/clusterdex). DexChartVersion pins the official dexidp chart
	// rendered per cluster (default 0.25.2, the ClusterDex CRD default).
	// DexImage optionally overrides the Dex image (repository:tag).
	// PlatformChartRepoURL/Name/Version locate the inari-platform chart
	// (OCI) backing the argocd-config ApplicationSet; an empty Version
	// disables the argocd-config fan-out (the dex appset still renders) —
	// the pin is human-maintained in the server chart env, like
	// AgentRecommendedVersion.
	DexChartVersion      string
	DexImage             string
	PlatformChartRepoURL string
	PlatformChartName    string
	PlatformChartVersion string
}

// KubeproxyConfig is the inari-kubeproxy data-plane binary's configuration
// (separate from Config: kubeproxy shares Postgres/OpenFGA/OIDC but has no
// NATS, Keycloak-admin, or module wiring of its own).
type KubeproxyConfig struct {
	ListenAddr    string
	LogLevel      string
	LogFormat     string
	DatabaseURL   string
	OIDCIssuerURL string
	// UserAudience is the audience pinned on user kubectl tokens
	// (kubelogin, per-tenant org-<slug>-kubectl clients).
	UserAudience     string
	OpenFGAAPIURL    string
	OpenFGAStoreName string

	CacheBackend          string
	RedisURL              string
	CachePEPTTL           time.Duration
	CacheMemoryMaxEntries int

	// KubectlAccessEnabled is the kubectl_access.enabled env kill-switch
	// (kill-switch v2): nil = env unset → runtime feature flag (DB provider)
	// wins; non-nil = explicit override beating any runtime value. Off →
	// 410 on proxy requests and tunnel-stream rejection.
	KubectlAccessEnabled *bool
	// CacheFlagsTTL bounds staleness of cached runtime feature-flag reads
	// (INARI_CACHE_FLAGS_TTL).
	CacheFlagsTTL time.Duration
	// MaxTunnelLifetime bounds a proxied connection before forced re-auth.
	MaxTunnelLifetime time.Duration
	// ConnByteCap is the per-connection proxied-byte cap (0 = unlimited).
	ConnByteCap       int64
	OpenResultTimeout time.Duration
	ShutdownTimeout   time.Duration
}

// LoadKubeproxy reads the kubeproxy configuration from INARI_* envs (shared
// names mirror Load so one env file can serve both binaries).
func LoadKubeproxy() (*KubeproxyConfig, error) {
	c := &KubeproxyConfig{
		ListenAddr:            env("INARI_KUBEPROXY_LISTEN_ADDR", ":8090"),
		LogLevel:              env("INARI_LOG_LEVEL", "info"),
		LogFormat:             env("INARI_LOG_FORMAT", "json"),
		DatabaseURL:           env("INARI_DATABASE_URL", "postgres://inari:inari@localhost:5432/inari?sslmode=disable"),
		OIDCIssuerURL:         env("INARI_OIDC_ISSUER_URL", "http://localhost:8081/realms/inari"),
		UserAudience:          env("INARI_KUBECTL_AUDIENCE", "kubernetes"),
		OpenFGAAPIURL:         env("INARI_OPENFGA_API_URL", "http://localhost:8082"),
		OpenFGAStoreName:      env("INARI_OPENFGA_STORE_NAME", "inari"),
		CacheBackend:          env("INARI_CACHE_BACKEND", "memory"),
		RedisURL:              env("INARI_REDIS_URL", "redis://localhost:6379/0"),
		CachePEPTTL:           durEnv("INARI_CACHE_PEP_TTL", 2*time.Second),
		CacheMemoryMaxEntries: int(intEnv("INARI_CACHE_MEMORY_MAX_ENTRIES", 10000)),
		KubectlAccessEnabled:  optionalBoolEnv("INARI_KUBECTL_ACCESS_ENABLED"),
		CacheFlagsTTL:         durEnv("INARI_CACHE_FLAGS_TTL", 10*time.Second),
		MaxTunnelLifetime:     durEnv("INARI_KUBEPROXY_MAX_TUNNEL_LIFETIME", 60*time.Minute),
		ConnByteCap:           intEnv("INARI_KUBEPROXY_CONN_BYTE_CAP", 1<<32),
		OpenResultTimeout:     durEnv("INARI_KUBEPROXY_OPEN_RESULT_TIMEOUT", 30*time.Second),
		ShutdownTimeout:       durEnv("INARI_SHUTDOWN_TIMEOUT", 10*time.Second),
	}
	if c.DatabaseURL == "" {
		return nil, fmt.Errorf("config: INARI_DATABASE_URL must not be empty")
	}
	if c.OIDCIssuerURL == "" {
		return nil, fmt.Errorf("config: INARI_OIDC_ISSUER_URL must not be empty")
	}
	if c.CacheBackend != "memory" && c.CacheBackend != "redis" {
		return nil, fmt.Errorf("config: INARI_CACHE_BACKEND must be \"memory\" or \"redis\", got %q", c.CacheBackend)
	}
	if c.CachePEPTTL <= 0 {
		return nil, fmt.Errorf("config: INARI_CACHE_PEP_TTL must be positive, got %s", c.CachePEPTTL)
	}
	if c.CacheFlagsTTL <= 0 {
		return nil, fmt.Errorf("config: INARI_CACHE_FLAGS_TTL must be positive, got %s", c.CacheFlagsTTL)
	}
	return c, nil
}

func Load() (*Config, error) {
	for _, key := range []string{
		"INARI_CATALOG_OCI_INDEX_REF",
		"INARI_CATALOG_OCI_PATH",
		"INARI_SCAFFOLD_TEMPLATE_OCI_INDEX_REF",
		"INARI_SCAFFOLD_TEMPLATE_DIR",
		"INARI_SCAFFOLD_TEMPLATE_VERIFY",
		"INARI_SCAFFOLD_TEMPLATE_COSIGN_IDENTITY",
		"INARI_SCAFFOLD_TEMPLATE_COSIGN_ISSUER",
	} {
		if os.Getenv(key) != "" {
			return nil, fmt.Errorf("config: %s was removed; use INARI_TRUSTED_SOURCES_FILE with catalog.sources/template.sources", key)
		}
	}
	c := &Config{
		HTTPAddr:                  env("INARI_HTTP_ADDR", ":8080"),
		LogLevel:                  env("INARI_LOG_LEVEL", "info"),
		LogFormat:                 env("INARI_LOG_FORMAT", "json"),
		DatabaseURL:               env("INARI_DATABASE_URL", "postgres://inari:inari@localhost:5432/inari?sslmode=disable"),
		OIDCIssuerURL:             env("INARI_OIDC_ISSUER_URL", "http://localhost:8081/realms/inari"),
		OIDCClientID:              env("INARI_OIDC_CLIENT_ID", "inari-server"),
		KeycloakBaseURL:           env("INARI_KEYCLOAK_BASE_URL", "http://localhost:8081"),
		KeycloakRealm:             env("INARI_KEYCLOAK_REALM", "inari"),
		KeycloakClientID:          env("INARI_KEYCLOAK_CLIENT_ID", "inari-platform-admin"),
		KeycloakClientSecret:      env("INARI_KEYCLOAK_CLIENT_SECRET", ""),
		PlanLimitsProvider:        env("INARI_PLAN_LIMITS_PROVIDER", "unlimited"),
		PlanLimitsCacheTTL:        durEnv("INARI_PLAN_LIMITS_CACHE_TTL", 30*time.Second),
		PlanLimitsUpgradeURL:      env("INARI_PLAN_LIMITS_UPGRADE_URL", ""),
		MeteringEmitter:           env("INARI_METERING_EMITTER", "noop"),
		OpenFGAAPIURL:             env("INARI_OPENFGA_API_URL", "http://localhost:8082"),
		OpenFGAStoreName:          env("INARI_OPENFGA_STORE_NAME", "inari"),
		PlatformAdminGroup:        env("INARI_PLATFORM_ADMIN_GROUP", "platform-admins"),
		PlatformGroupSyncInterval: durEnv("INARI_PLATFORM_GROUP_SYNC_INTERVAL", 30*time.Second),
		OrgGroupSyncInterval:      durEnv("INARI_ORG_GROUP_SYNC_INTERVAL", 30*time.Second),
		OutboxPollInterval:        durEnv("INARI_OUTBOX_POLL_INTERVAL", time.Second),
		NATSURL:                   env("INARI_NATS_URL", ""),
		NATSStreamReplicas:        int(intEnv("INARI_NATS_STREAM_REPLICAS", 1)),
		ShutdownTimeout:           durEnv("INARI_SHUTDOWN_TIMEOUT", 10*time.Second),
		LeaderLeaseTTL:            durEnv("INARI_LEADER_LEASE_TTL", 10*time.Second),

		CacheBackend:          env("INARI_CACHE_BACKEND", "memory"),
		RedisURL:              env("INARI_REDIS_URL", "redis://localhost:6379/0"),
		CachePEPTTL:           durEnv("INARI_CACHE_PEP_TTL", 2*time.Second),
		CacheTenantTTL:        durEnv("INARI_CACHE_TENANT_TTL", 10*time.Second),
		CacheMemoryMaxEntries: int(intEnv("INARI_CACHE_MEMORY_MAX_ENTRIES", 10000)),

		RegistrationTokenTTL:       durEnv("INARI_REGISTRATION_TOKEN_TTL", time.Hour),
		EnrollmentApprovalRequired: boolEnv("INARI_ENROLLMENT_APPROVAL_REQUIRED", false),
		AgentImageRepo:             env("INARI_AGENT_IMAGE_REPO", "ghcr.io/7k-inari/inari-agent"),
		AgentGatewayAddress:        env("INARI_AGENT_GATEWAY_ADDRESS", "https://inari-server.example.com"),
		ExtensionGatewayAudience:   env("INARI_EXTENSION_GATEWAY_AUDIENCE", "inari-extension-gateway"),
		SupportedPluginContracts:   listEnv("INARI_SUPPORTED_PLUGIN_CONTRACTS", []string{extensionv1.BackendContractV1}),
		SupportedUIHostAPIs:        listEnv("INARI_SUPPORTED_UI_HOST_APIS", []string{extensionv1.UIHostAPIV1}),
		ExtensionContractsRequired: boolEnv("INARI_EXTENSION_CONTRACTS_REQUIRED", false),
		ServerVersion:              env("INARI_SERVER_VERSION", buildinfo.Version),
		ESOSecretStore:             env("INARI_ESO_SECRET_STORE", "inari-platform"),
		ESOSecretNamespace:         env("INARI_ESO_SECRET_NAMESPACE", ""),

		VaultAddr:        env("INARI_VAULT_ADDR", ""),
		VaultToken:       env("INARI_VAULT_TOKEN", ""),
		VaultKVMount:     env("INARI_VAULT_KV_MOUNT", "secret"),
		VaultAuthMethod:  env("INARI_VAULT_AUTH_METHOD", "token"),
		VaultK8sRole:     env("INARI_VAULT_K8S_ROLE", ""),
		VaultK8sAuthPath: env("INARI_VAULT_K8S_AUTH_PATH", ""),
		VaultK8sTokenPath: env("INARI_VAULT_K8S_TOKEN_PATH",
			"/var/run/secrets/kubernetes.io/serviceaccount/token"),

		TrustedSourcesFile:       env("INARI_TRUSTED_SOURCES_FILE", ""),
		CatalogSyncInterval:      durEnv("INARI_CATALOG_SYNC_INTERVAL", 0),
		TemplateSyncInterval:     durEnv("INARI_TEMPLATE_SYNC_INTERVAL", 0),
		GitProvider:              env("INARI_GIT_PROVIDER", "fake"),
		GitLocalRoot:             env("INARI_GIT_LOCAL_ROOT", "/var/lib/inari/git"),
		GitHubAppID:              intEnv("INARI_GITHUB_APP_ID", 0),
		GitHubInstallationID:     intEnv("INARI_GITHUB_APP_INSTALLATION_ID", 0),
		GitHubAppPrivateKeyFile:  env("INARI_GITHUB_APP_PRIVATE_KEY_FILE", ""),
		GitHubAPIBase:            env("INARI_GITHUB_API_BASE", ""),
		GitHubAppSlug:            env("INARI_GITHUB_APP_SLUG", ""),
		GitHubInstallCacheTTL:    durEnv("INARI_GITHUB_INSTALL_CACHE_TTL", 5*time.Minute),
		GitHubAllowedAPIBases:    listEnv("INARI_GITHUB_ALLOWED_API_BASES", nil),
		TenantGitKeyMountRoot:    env("INARI_TENANT_GIT_KEY_MOUNT_ROOT", "/var/run/inari/tenant-git-keys"),
		WebhookBaseURL:           env("INARI_WEBHOOK_BASE_URL", ""),
		WebhookReconcileInterval: durEnv("INARI_WEBHOOK_RECONCILE_INTERVAL", 5*time.Minute),

		UserGitEnabled:                boolEnv("INARI_USERGIT_ENABLED", false),
		UserGitGitHubClientID:         env("INARI_USERGIT_GITHUB_CLIENT_ID", ""),
		UserGitGitHubClientSecretFile: env("INARI_USERGIT_GITHUB_CLIENT_SECRET_FILE", ""),
		UserGitGitHubScopes:           env("INARI_USERGIT_GITHUB_SCOPES", "repo read:user"),
		UserGitCallbackURL:            env("INARI_USERGIT_CALLBACK_URL", ""),
		UserGitUIReturnURL:            env("INARI_USERGIT_UI_RETURN_URL", "/settings/git"),
		UserGitAPIBaseAllowlist:       listEnv("INARI_USERGIT_API_BASE_ALLOWLIST", nil),
		UserGitKEKBackend:             env("INARI_USERGIT_KEK_BACKEND", "static"),
		UserGitTransitAddr:            env("INARI_USERGIT_TRANSIT_ADDR", ""),
		UserGitTransitMount:           env("INARI_USERGIT_TRANSIT_MOUNT", "transit"),
		UserGitTransitKeyName:         env("INARI_USERGIT_TRANSIT_KEY_NAME", "inari-usergit"),
		UserGitTransitTokenFile:       env("INARI_USERGIT_TRANSIT_TOKEN_FILE", ""),
		UserGitStateKeyFile:           env("INARI_USERGIT_STATE_KEY_FILE", ""),
		UserGitStateTTL:               durEnv("INARI_USERGIT_STATE_TTL", 10*time.Minute),
		UserGitAccessCacheSkew:        durEnv("INARI_USERGIT_ACCESS_CACHE_SKEW", time.Minute),

		TZFAWSMode:           env("INARI_TZF_AWS_MODE", "fake"),
		TZFApprovalRequired:  boolEnv("INARI_TZF_APPROVAL_REQUIRED", true),
		TZFAccountQuota:      intEnv("INARI_TZF_ACCOUNT_QUOTA", 10),
		TZFAllowedRegions:    listEnv("INARI_TZF_ALLOWED_REGIONS", []string{"eu-west-1", "us-east-1"}),
		TZFAllowedTiers:      listEnv("INARI_TZF_ALLOWED_TIERS", []string{"starter"}),
		TZFRequiredTags:      listEnv("INARI_TZF_REQUIRED_TAGS", nil),
		TZFReconcileInterval: durEnv("INARI_TZF_RECONCILE_INTERVAL", 30*time.Second),
		TZFStepMaxAttempts:   intEnv("INARI_TZF_STEP_MAX_ATTEMPTS", 5),

		ScaffoldReconcileInterval: durEnv("INARI_SCAFFOLD_RECONCILE_INTERVAL", 30*time.Second),
		ScaffoldStepMaxAttempts:   intEnv("INARI_SCAFFOLD_STEP_MAX_ATTEMPTS", 5),
		ScaffoldGitOrg:            env("INARI_SCAFFOLD_GIT_ORG", ""),
		ScaffoldRunTTL:            durEnv("INARI_SCAFFOLD_RUN_TTL", 7*24*time.Hour),
		ScaffoldTemplateCacheDir:  env("INARI_SCAFFOLD_TEMPLATE_CACHE_DIR", ""),

		UiExtensionVerify:         boolEnv("INARI_UI_EXTENSION_VERIFY", false),
		UiExtensionCosignIdentity: env("INARI_UI_EXTENSION_COSIGN_IDENTITY", ""),
		UiExtensionCosignIssuer:   env("INARI_UI_EXTENSION_COSIGN_ISSUER", ""),

		PlatformGitOpsRepo: env("INARI_PLATFORM_GITOPS_REPO", ""),
		GitStateRepoOrg:    env("INARI_GIT_STATE_REPO_ORG", ""),
		RBACTeamRepoWrites: boolEnv("INARI_RBAC_TEAM_REPO_WRITES", false),

		CurrentAgentVersion:     env("INARI_AGENT_VERSION", ""),
		AgentSupportedRange:     env("INARI_AGENT_SUPPORTED_RANGE", ""),
		AgentRecommendedVersion: env("INARI_AGENT_RECOMMENDED_VERSION", ""),
		AgentStreamMaxRecvBytes: int(intEnv("INARI_AGENT_STREAM_MAX_RECV_BYTES", 8<<20)),
		AgentFloatLatest:        boolEnv("INARI_AGENT_FLOAT_LATEST", false),
		FleetAdvanceInterval:    durEnv("INARI_FLEET_ADVANCE_INTERVAL", 10*time.Second),
		DriftSweepInterval:      durEnv("INARI_DRIFT_SWEEP_INTERVAL", time.Minute),

		IdentityScopes: identityScopesEnv("INARI_IDENTITY_SCOPES", DefaultIdentityScopes),

		KubeproxyPublicURL:       env("INARI_KUBEPROXY_PUBLIC_URL", ""),
		KubectlAccessEnabled:     optionalBoolEnv("INARI_KUBECTL_ACCESS_ENABLED"),
		TunnelHeartbeatFreshness: durEnv("INARI_KUBEPROXY_HEARTBEAT_FRESHNESS", 45*time.Second),
		CacheFlagsTTL:            durEnv("INARI_CACHE_FLAGS_TTL", 10*time.Second),
		FlagsProvider:            env("INARI_FLAGS_PROVIDER", ""),
		FlagsProviderURL:         env("INARI_FLAGS_PROVIDER_URL", ""),

		DexChartVersion:      env("INARI_DEX_CHART_VERSION", "0.25.2"),
		DexImage:             env("INARI_DEX_IMAGE", ""),
		PlatformChartRepoURL: env("INARI_PLATFORM_CHART_REPO_URL", "oci://ghcr.io/7k-inari/charts"),
		PlatformChartName:    env("INARI_PLATFORM_CHART_NAME", "inari-platform"),
		PlatformChartVersion: env("INARI_PLATFORM_CHART_VERSION", ""),
	}
	if c.TrustedSourcesFile != "" {
		raw, err := os.ReadFile(c.TrustedSourcesFile)
		if err != nil {
			return nil, fmt.Errorf("config: read INARI_TRUSTED_SOURCES_FILE %q: %w", c.TrustedSourcesFile, err)
		}
		sources, err := trustedsource.DecodeFile(raw)
		if err != nil {
			return nil, fmt.Errorf("config: parse INARI_TRUSTED_SOURCES_FILE %q: %w", c.TrustedSourcesFile, err)
		}
		if sources.Environment != trustedsource.EnvironmentDevelopment {
			for _, group := range []struct {
				name  string
				group *trustedsource.SourceGroup
			}{
				{name: "catalog", group: sources.Catalog},
				{name: "template", group: sources.Template},
			} {
				if group.group == nil {
					continue
				}
				for i, source := range group.group.Sources {
					if source.AllowUnsigned != "" {
						return nil, fmt.Errorf("config: INARI_TRUSTED_SOURCES_FILE %q: %s.sources[%d].allowUnsigned requires environment development", c.TrustedSourcesFile, group.name, i)
					}
				}
			}
		}
		c.TrustedSources = sources
		if sources.Catalog != nil && sources.Catalog.SyncInterval != "" {
			interval, err := time.ParseDuration(sources.Catalog.SyncInterval)
			if err != nil {
				return nil, fmt.Errorf("config: catalog.syncInterval: %w", err)
			}
			c.CatalogSyncInterval = interval
		}
		if sources.Template != nil && sources.Template.SyncInterval != "" {
			interval, err := time.ParseDuration(sources.Template.SyncInterval)
			if err != nil {
				return nil, fmt.Errorf("config: template.syncInterval: %w", err)
			}
			c.TemplateSyncInterval = interval
		}
	}
	var err error
	c.TenantProvisioningIdentities, err = serviceIdentitiesEnv("INARI_TENANT_PROVISIONING_IDENTITIES")
	if err != nil {
		return nil, err
	}
	c.AuditServiceIdentities, err = serviceIdentitiesEnv("INARI_AUDIT_SERVICE_IDENTITIES")
	if err != nil {
		return nil, err
	}
	if c.PlanLimitsProvider != "unlimited" && c.PlanLimitsProvider != "keycloak" {
		return nil, fmt.Errorf("config: INARI_PLAN_LIMITS_PROVIDER must be %q or %q, got %q", "unlimited", "keycloak", c.PlanLimitsProvider)
	}
	if c.MeteringEmitter != "noop" && c.MeteringEmitter != "outbox" {
		return nil, fmt.Errorf("config: INARI_METERING_EMITTER must be %q or %q, got %q", "noop", "outbox", c.MeteringEmitter)
	}
	if c.PlanLimitsCacheTTL < 0 {
		return nil, fmt.Errorf("config: INARI_PLAN_LIMITS_CACHE_TTL must not be negative")
	}
	if c.PlanLimitsUpgradeURL != "" {
		upgradeURL, err := url.ParseRequestURI(c.PlanLimitsUpgradeURL)
		if err != nil || upgradeURL.Scheme != "https" || upgradeURL.Host == "" {
			return nil, fmt.Errorf("config: INARI_PLAN_LIMITS_UPGRADE_URL must be an absolute HTTPS URL")
		}
	}
	c.SupportedPluginContracts, err = extensionv1.NormalizeSupportSet(c.SupportedPluginContracts)
	if err != nil {
		return nil, fmt.Errorf("config: INARI_SUPPORTED_PLUGIN_CONTRACTS: %w", err)
	}
	c.SupportedUIHostAPIs, err = extensionv1.NormalizeSupportSet(c.SupportedUIHostAPIs)
	if err != nil {
		return nil, fmt.Errorf("config: INARI_SUPPORTED_UI_HOST_APIS: %w", err)
	}
	if c.ServerVersion == "" {
		return nil, fmt.Errorf("config: INARI_SERVER_VERSION must not be empty")
	}
	if c.DatabaseURL == "" {
		return nil, fmt.Errorf("config: INARI_DATABASE_URL must not be empty")
	}
	if c.OIDCIssuerURL == "" {
		return nil, fmt.Errorf("config: INARI_OIDC_ISSUER_URL must not be empty")
	}
	if c.NATSURL == "" {
		return nil, fmt.Errorf("config: INARI_NATS_URL must not be empty (ADR-0014: the event bus is obligatory)")
	}
	if c.AgentSupportedRange != "" {
		if _, err := semver.ParseRange(c.AgentSupportedRange); err != nil {
			return nil, fmt.Errorf("config: INARI_AGENT_SUPPORTED_RANGE %q is not a valid semver range: %w", c.AgentSupportedRange, err)
		}
	}
	if c.NATSStreamReplicas < 1 {
		return nil, fmt.Errorf("config: INARI_NATS_STREAM_REPLICAS must be >= 1, got %d", c.NATSStreamReplicas)
	}
	if c.CacheBackend != "memory" && c.CacheBackend != "redis" {
		return nil, fmt.Errorf("config: INARI_CACHE_BACKEND must be \"memory\" or \"redis\", got %q", c.CacheBackend)
	}
	// TTLs must be positive: both backends treat ttl <= 0 as "never expire",
	// which would silently disable the documented staleness bound.
	if c.CachePEPTTL <= 0 {
		return nil, fmt.Errorf("config: INARI_CACHE_PEP_TTL must be positive (1-5s recommended), got %s", c.CachePEPTTL)
	}
	if c.CacheTenantTTL <= 0 {
		return nil, fmt.Errorf("config: INARI_CACHE_TENANT_TTL must be positive, got %s", c.CacheTenantTTL)
	}
	if c.CacheFlagsTTL <= 0 {
		return nil, fmt.Errorf("config: INARI_CACHE_FLAGS_TTL must be positive, got %s", c.CacheFlagsTTL)
	}
	switch c.FlagsProvider {
	case "":
		if c.FlagsProviderURL != "" {
			return nil, fmt.Errorf("config: INARI_FLAGS_PROVIDER_URL requires INARI_FLAGS_PROVIDER")
		}
	case "ofrep":
		if c.FlagsProviderURL == "" {
			return nil, fmt.Errorf("config: INARI_FLAGS_PROVIDER=ofrep requires INARI_FLAGS_PROVIDER_URL")
		}
	default:
		return nil, fmt.Errorf("config: INARI_FLAGS_PROVIDER must be empty or \"ofrep\", got %q", c.FlagsProvider)
	}
	if c.UserGitKEKBackend != "static" && c.UserGitKEKBackend != "transit" {
		return nil, fmt.Errorf("config: INARI_USERGIT_KEK_BACKEND must be \"static\" or \"transit\", got %q", c.UserGitKEKBackend)
	}
	if c.UserGitKEKBackend == "transit" {
		if c.UserGitTransitAddr == "" || c.UserGitTransitTokenFile == "" || c.UserGitTransitKeyName == "" {
			return nil, fmt.Errorf("config: transit KEK requires INARI_USERGIT_TRANSIT_ADDR, INARI_USERGIT_TRANSIT_TOKEN_FILE and INARI_USERGIT_TRANSIT_KEY_NAME")
		}
	}
	if c.UserGitEnabled {
		if c.UserGitGitHubClientID == "" || c.UserGitGitHubClientSecretFile == "" {
			return nil, fmt.Errorf("config: INARI_USERGIT_ENABLED requires INARI_USERGIT_GITHUB_CLIENT_ID and INARI_USERGIT_GITHUB_CLIENT_SECRET_FILE")
		}
		if c.UserGitCallbackURL == "" {
			return nil, fmt.Errorf("config: INARI_USERGIT_ENABLED requires INARI_USERGIT_CALLBACK_URL")
		}
	}
	return c, nil
}

func serviceIdentitiesEnv(key string) (map[string]string, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return nil, nil
	}
	out := map[string]string{}
	for _, entry := range strings.Split(raw, ",") {
		parts := strings.Split(strings.TrimSpace(entry), ":")
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			return nil, fmt.Errorf("config: %s entries must be client-id:service-account-subject", key)
		}
		clientID := strings.TrimSpace(parts[0])
		if _, exists := out[clientID]; exists {
			return nil, fmt.Errorf("config: %s contains duplicate client %q", key, clientID)
		}
		out[clientID] = strings.TrimSpace(parts[1])
	}
	return out, nil
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func durEnv(key string, def time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	if d, err := time.ParseDuration(v); err == nil {
		return d
	}
	if n, err := strconv.Atoi(v); err == nil {
		return time.Duration(n) * time.Second
	}
	return def
}

func boolEnv(key string, def bool) bool {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return def
	}
	return b
}

// optionalBoolEnv is the three-state variant of boolEnv (kill-switch v2
// precedence): nil when the env is unset or empty (runtime flag wins); a
// non-nil pointer when explicitly set (env wins). An unparseable value is
// treated as set to the flag's safe default true — a typoed kill-switch must
// never silently hand control to runtime state.
func optionalBoolEnv(key string) *bool {
	v := os.Getenv(key)
	if v == "" {
		return nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		t := true
		return &t
	}
	return &b
}

func intEnv(key string, def int64) int64 {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return def
	}
	return n
}

// listEnv reads a comma-separated list; empty means the default.
func listEnv(key string, def []string) []string {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// identityScopesEnv reads the scopes catalog as JSON
// ([{audience, scopes: []}]); empty or invalid means the default.
func identityScopesEnv(key string, def []ServiceScopes) []ServiceScopes {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	var out []ServiceScopes
	if err := json.Unmarshal([]byte(v), &out); err != nil || len(out) == 0 {
		return def
	}
	return out
}
