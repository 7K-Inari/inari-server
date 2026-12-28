// Package agentgateway implements the Agent Gateway module (plan §5.2):
// Connect-RPC stream termination per the inari-api M1 protos, per-agent
// command queues with at-least-once delivery, heartbeat, checksum-based
// resync, and the one-time registration exchange. Agent identity always
// comes from the token's hardcoded cluster_id claim — never self-asserted.
package agentgateway

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect/v2"
	agentv1 "github.com/7K-Inari/inari-api/gen/go/inari/agent/v1"
	"github.com/google/uuid"

	"github.com/7K-Inari/inari-server/internal/addons"
	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/capabilities"
	"github.com/7K-Inari/inari-server/internal/clusterregistry"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/secrets"
	"github.com/7K-Inari/inari-server/internal/types"
)

// Config tunes the gateway runtime behavior.
type Config struct {
	PingInterval         time.Duration
	CommandPollInterval  time.Duration
	CommandPollJitter    time.Duration
	CommandRetryAfter    time.Duration
	CommandAckFallback   time.Duration
	InstanceID           string
	SessionTTL           time.Duration
	SessionRenewInterval time.Duration
	SessionRenewJitter   time.Duration
	// SessionMetricsInterval/Timeout bound the single per-pod DB snapshot
	// poll. They are internal configuration/test seams, not deployment knobs.
	SessionMetricsInterval time.Duration
	SessionMetricsTimeout  time.Duration
	ListenerReconnectMax   time.Duration
	// OIDCIssuerURL is advertised to agents at registration.
	OIDCIssuerURL string
	// CurrentAgentVersion is the control plane's supported agent version
	// (N); agents at N and N−1 are supported (plan §11/5). Legacy fallback
	// policy, superseded by AgentSupportedRange when set.
	CurrentAgentVersion string
	// AgentSupportedRange is the platform-declared semver range of
	// supported agent versions (e.g. ">=0.5.0 <0.6.0"). When set, the
	// handshake skew check evaluates against it instead of N/N−1.
	AgentSupportedRange string
	// AgentRecommendedVersion is the agent version the platform
	// recommends; advertised to agents in the handshake response. Empty
	// means no recommendation.
	AgentRecommendedVersion string
	// ESO delivery reference for the OIDC client secret (plan §5.3) — the
	// secret value itself never transits this API.
	ESOSecretStore     string
	ESOSecretName      string
	ESOSecretNamespace string
	ESOSecretKey       string
	// StreamMaxRecvBytes is the per-message read limit on the agent-facing
	// Connect mounts (see DefaultStreamMaxRecvBytes).
	StreamMaxRecvBytes int
}

func (c *Config) withDefaults() Config {
	out := *c
	if out.PingInterval <= 0 {
		out.PingInterval = 30 * time.Second
	}
	if out.CommandPollInterval <= 0 {
		out.CommandPollInterval = time.Second
	}
	if out.CommandRetryAfter <= 0 {
		out.CommandRetryAfter = 30 * time.Second
	}
	if out.CommandPollInterval < out.CommandRetryAfter {
		out.CommandPollInterval = out.CommandRetryAfter
	}
	if out.CommandPollJitter <= 0 {
		out.CommandPollJitter = out.CommandRetryAfter / 4
	}
	if out.CommandAckFallback <= 0 {
		out.CommandAckFallback = 5 * time.Second
	}
	if out.InstanceID == "" {
		host, _ := os.Hostname()
		if host == "" {
			host = "inari-server"
		}
		out.InstanceID = host + "/" + uuid.NewString()
	}
	if out.SessionTTL <= 0 {
		out.SessionTTL = 30 * time.Second
	}
	if out.SessionRenewInterval <= 0 {
		out.SessionRenewInterval = 10 * time.Second
	}
	if out.SessionRenewJitter < 0 {
		out.SessionRenewJitter = 0
	}
	if out.SessionMetricsInterval <= 0 {
		out.SessionMetricsInterval = 15 * time.Second
	}
	if out.SessionMetricsTimeout <= 0 {
		out.SessionMetricsTimeout = 5 * time.Second
	}
	if out.ListenerReconnectMax <= 0 {
		out.ListenerReconnectMax = 5 * time.Second
	}
	if maxRenew := out.SessionRenewInterval + out.SessionRenewJitter; out.SessionTTL <= maxRenew {
		out.SessionTTL = 3 * maxRenew
	}
	if out.ESOSecretName == "" {
		out.ESOSecretName = "inari-agent-oidc-client"
	}
	if out.ESOSecretNamespace == "" {
		out.ESOSecretNamespace = "inari-system"
	}
	if out.ESOSecretKey == "" {
		out.ESOSecretKey = "client-secret"
	}
	if out.StreamMaxRecvBytes <= 0 {
		out.StreamMaxRecvBytes = DefaultStreamMaxRecvBytes
	}
	return out
}

// commandQueue is the session-facing command-queue seam (*Queue implements
// it; tests fake it).
type commandQueue interface {
	Enqueue(ctx context.Context, cmd *types.AgentCommand) error
	Due(ctx context.Context, clusterID string, limit int) ([]types.AgentCommand, error)
	MarkDeliveredBatch(ctx context.Context, clusterID string, ids []string) error
	Complete(ctx context.Context, clusterID, id string, status types.CommandStatus, message string) (bool, error)
	CompletePendingByType(ctx context.Context, clusterID, cmdType, message string) ([]string, error)
	GetForCluster(ctx context.Context, clusterID, id string) (*types.AgentCommand, error)
	ResolveForAck(ctx context.Context, clusterID, bareID string) (*types.AgentCommand, error)
}

// capabilityIngestor is the session-facing capability-ingest seam
// (*capabilities.Service implements it; session tests fake it). Framed full
// syncs arrive in byte-bounded chunks: IngestChunk applies each chunk's
// upserts, FinalizeSync runs reconciliation + checksum on the terminal
// (empty) chunk.
type capabilityIngestor interface {
	Ingest(ctx context.Context, orgID, clusterID string, upd types.CapabilityIngest) error
	IngestChunk(ctx context.Context, orgID, clusterID string, items []types.CapabilityItem) (int, error)
	FinalizeSync(ctx context.Context, orgID, clusterID string, keep []types.CapabilityItem, stateChecksum string, upserted int) (int, error)
}

// Gateway bundles the Agent Gateway dependencies.
type Gateway struct {
	registry         *clusterregistry.Service
	clients          clusterregistry.ClientManager
	caps             capabilityIngestor
	queue            commandQueue
	audit            *audit.Store
	db               *db.DB
	cfg              Config
	statusSink       StatusSink
	verificationSink VerificationSink
	// addonDiscovery ingests scanner-reported addons (Feature C; nil-safe:
	// reports are drop-and-log until wired).
	addonDiscovery AddonDiscoverySink
	// instanceFailures marks instances failed when the agent NACKs a
	// delivery command (nil-safe).
	instanceFailures InstanceFailureSink
	// secrets delivers the OIDC client secret to the platform secret store
	// (ESO path); nil means delivery is unconfigured and registration fails
	// explicitly with CodeUnavailable instead of a false promise.
	secrets secrets.Writer
	// storeLookup resolves the platform ESO SecretStore name from the
	// secret-stores registry (M6.W4); nil means fall back to
	// cfg.ESOSecretStore.
	storeLookup SecretStoreLookup
	// platform records per-cluster keycloak-client desired state (M7.W2);
	// nil means platform-resource tracking is disabled.
	platform PlatformResourceEnsurer
	// baselineRepos resolves a cluster's bound baseline repo from the
	// tenant_git_repos registry (Feature A); nil means the field is
	// omitted from registration responses.
	baselineRepos BaselineRepoLookup
	// flags reads runtime feature flags (cluster_dex.fanout kill-switch);
	// nil means feature defaults apply (Dex provisioning on).
	flags FlagEvaluator
	// sessions fences duplicate agent streams: at most one live session per
	// cluster identity (last-writer-wins eviction, see session_registry.go).
	sessionsMu       sync.Mutex
	sessions         map[string]*sessionHandle
	admissionLocks   sync.Map
	sessionStore     sessionStore
	metrics          Metrics
	commandMetricsMu sync.Mutex
	commandTimings   map[commandTimingKey]*commandTiming
	ackMu            sync.Mutex
	ackWaiters       map[commandWaiterKey]map[chan struct{}]struct{}

	lifecycleMu   sync.RWMutex
	accepting     bool
	shuttingDown  bool
	runOnce       sync.Once
	runCancel     context.CancelFunc
	runWG         sync.WaitGroup
	sessionsWG    sync.WaitGroup
	listenerReady chan struct{}
	// vault mints/redeems per-user credential refs for InvokeAction (W3);
	// nil means raw user tokens on the extension hop fail closed.
	vault *CredentialVault
}

// BaselineRepoLookup resolves a cluster's bound baseline repo from the
// tenant_git_repos registry (Feature A).
type BaselineRepoLookup interface {
	// BaselineRepo returns the repo slug ("owner/name") for the cluster's
	// bound baseline, or empty when unbound.
	BaselineRepo(ctx context.Context, clusterID string) (string, error)
}

// WithBaselineRepoLookup wires the baseline repo registry lookup (nil-safe).
func (g *Gateway) WithBaselineRepoLookup(l BaselineRepoLookup) *Gateway {
	g.baselineRepos = l
	return g
}

// FlagEvaluator is the feature-flag read seam (featureflags.Resolver).
type FlagEvaluator interface {
	Bool(ctx context.Context, key, clusterID string) bool
}

// WithFeatureFlags wires the runtime flag resolver (nil-safe: nil keeps
// registered flag defaults).
func (g *Gateway) WithFeatureFlags(f FlagEvaluator) *Gateway {
	g.flags = f
	return g
}

// WithCredentialVault wires the W3 credential vault (nil-safe).
func (g *Gateway) WithCredentialVault(v *CredentialVault) *Gateway {
	g.vault = v
	return g
}

// CredentialVault exposes the wired vault (nil when unconfigured).
func (g *Gateway) CredentialVault() *CredentialVault { return g.vault }

// SecretStoreLookup resolves platform-scoped SecretStore names from the
// registry (secretstores.Service seam). ErrNotFound from the registry means
// "keep the configured default".
type SecretStoreLookup interface {
	PlatformStoreName(ctx context.Context, name string) (string, error)
}

// PlatformResourceEnsurer records the desired state of the per-cluster OIDC
// client as a platform-resource row (platformresources.Service seam, M7.W2).
type PlatformResourceEnsurer interface {
	EnsureDesired(ctx context.Context, orgID string, kind types.PlatformResourceKind, name string, desired json.RawMessage) (*types.PlatformResource, error)
	// MarkProvisioned records a server-provisioned resource as ready (no
	// operator CR exists for it; the control plane is the source of truth).
	MarkProvisioned(ctx context.Context, orgID string, kind types.PlatformResourceKind, name, detail string) error
	// RenderKeycloakClientClaim renders the provider-keycloak TenantClient
	// claim (+ ESO secret-delivery plumbing) into the hub-facing platform
	// repo (operator sunset Phase 1, decision D3). rendered=false means the
	// render cutover is off/unwired. Dual-run: the caller keeps upserting
	// the desired-state row either way so the resources view keeps listing
	// the client. issuerURL is the platform OIDC issuer (the tenant realm
	// issuer is derived from it).
	RenderKeycloakClientClaim(ctx context.Context, orgID, clusterID, clientID, issuerURL string) (rendered bool, err error)
}

// WithPlatformResources wires the platform-resources module so cluster
// registration tracks the keycloak-client desired state.
func (g *Gateway) WithPlatformResources(e PlatformResourceEnsurer) *Gateway {
	g.platform = e
	return g
}

// WithSecretStoreLookup wires the registry lookup for the ESO store name
// advertised at registration. Nil-safe: unset keeps the config default.
func (g *Gateway) WithSecretStoreLookup(l SecretStoreLookup) *Gateway {
	g.storeLookup = l
	return g
}

func NewGateway(d *db.DB, registry *clusterregistry.Service, clients clusterregistry.ClientManager,
	caps *capabilities.Service, auditStore *audit.Store, cfg Config) *Gateway {
	c := cfg.withDefaults()
	return &Gateway{
		registry:      registry,
		clients:       clients,
		caps:          caps,
		queue:         NewQueue(d, c.CommandRetryAfter),
		audit:         auditStore,
		db:            d,
		cfg:           c,
		sessionStore:  newPostgresSessionStore(d),
		accepting:     true,
		listenerReady: make(chan struct{}),
	}
}

// WithSecretWriter attaches the platform secret-store delivery seam used by
// the registration exchange. Must be set before agents register.
func (g *Gateway) WithSecretWriter(w secrets.Writer) *Gateway {
	g.secrets = w
	return g
}

// Queue exposes the durable command queue for future modules (Orchestrator).
func (g *Gateway) Queue() *Queue { return g.queue.(*Queue) }

// StatusSink consumes agent status-update events (Resources Inventory).
type StatusSink interface {
	ApplyStatus(ctx context.Context, orgID, clusterID string, upd StatusUpdate) (bool, error)
}

// SetStatusSink wires the inventory module post-construction (nil-safe:
// status updates are drop-and-log until wired).
func (g *Gateway) SetStatusSink(s StatusSink) { g.statusSink = s }

// VerificationSink consumes exact signed-suite reports from the authenticated
// existing stream. There is no public result-ingest endpoint.
type VerificationSink interface {
	ApplyReport(ctx context.Context, orgID, clusterID string, report *agentv1.VerificationReport) error
}

// SetVerificationSink wires generic verification post-construction.
func (g *Gateway) SetVerificationSink(s VerificationSink) { g.verificationSink = s }

// AddonDiscoverySink consumes scanner-reported addon batches (the addons
// module's IngestDiscovery seam, Feature C).
type AddonDiscoverySink interface {
	IngestDiscovery(ctx context.Context, orgID, clusterID string, items []addons.DiscoveredAddon) error
}

// SetAddonDiscoverySink wires the addons module post-construction
// (nil-safe: ReportAddons events are drop-and-log until wired).
func (g *Gateway) SetAddonDiscoverySink(s AddonDiscoverySink) { g.addonDiscovery = s }

// InstanceFailureSink surfaces agent delivery failures on resource
// instances (inventory.Service seam).
type InstanceFailureSink interface {
	MarkFailed(ctx context.Context, instanceID, message string) error
}

// SetInstanceFailureSink wires the inventory failure sink (nil-safe: NACKed
// app registrations only update the command row until wired).
func (g *Gateway) SetInstanceFailureSink(s InstanceFailureSink) { g.instanceFailures = s }

type agentIdentityKey struct{}

// AgentIdentityFromContext returns the authenticated agent identity.
func AgentIdentityFromContext(ctx context.Context) *authn.Identity {
	id, _ := ctx.Value(agentIdentityKey{}).(*authn.Identity)
	return id
}

// AuthInterceptor authenticates agent calls (unary + streaming): bearer JWT
// validated against the platform IdP, and the hardcoded cluster_id claim is
// the agent identity (plan §5.2 — never self-asserted). In connect v2 the
// interceptor wraps the whole call before unmarshaling.
func AuthInterceptor(v authn.Validator) connect.ServerInterceptor {
	i := &streamAuthInterceptor{v: v}
	return func(next connect.ServerFunc) connect.ServerFunc {
		return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
			var header string
			if info, ok := connect.CallInfoForServerContext(ctx); ok {
				header = info.RequestHeader().Get("Authorization")
			}
			id, err := authenticate(i.v, ctx, header)
			if err != nil {
				return err
			}
			return next(context.WithValue(ctx, agentIdentityKey{}, id), spec, stream)
		}
	}
}

type streamAuthInterceptor struct{ v authn.Validator }

func authenticate(v authn.Validator, ctx context.Context, header string) (*authn.Identity, error) {
	const prefix = "Bearer "
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return nil, connect.Errorf(connect.CodeUnauthenticated, "missing bearer token")
	}
	id, err := v.Validate(ctx, header[len(prefix):])
	if err != nil {
		return nil, connect.Errorf(connect.CodeUnauthenticated, "invalid token")
	}
	if id.ClusterID == "" {
		return nil, connect.Errorf(connect.CodeUnauthenticated, "token has no cluster_id claim")
	}
	return id, nil
}
