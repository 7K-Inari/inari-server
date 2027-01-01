// Package types holds minimal local contract types used behind module
// interfaces. Once inari-api tags v0.1.0 these are replaced by the pinned
// contract packages (see AGENTS.md §6).
package types

import (
	"encoding/json"
	"time"

	extensionv1 "github.com/7K-Inari/inari-api/contract/extension/v1"
)

// Role is an org-scoped, admin-customizable bundle of permission slugs
// (ADR-0013). Four built-ins (admin/operator/editor/viewer) are seeded per
// tenant — deletion-protected but editable. Name is the URL identifier and
// the ClusterRole suffix; it is immutable for built-ins.
type Role struct {
	ID          string    `json:"id"`
	OrgID       string    `json:"orgId"`
	Name        string    `json:"name"`
	DisplayName string    `json:"displayName"`
	Description string    `json:"description"`
	Builtin     bool      `json:"builtin"`
	Permissions []string  `json:"permissions"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

// Organization lifecycle statuses (ADR-0006): a deleting tenant is frozen
// (write paths and reconcilers skip it) until teardown completes and the row
// is removed.
const (
	OrgStatusActive   = "active"
	OrgStatusDeleting = "deleting"
	OrgStatusDeleted  = "deleted"
)

type Organization struct {
	ID            string    `json:"id"`
	Slug          string    `json:"slug"`
	DisplayName   string    `json:"displayName"`
	KeycloakOrgID string    `json:"keycloakOrgId"`
	Status        string    `json:"status"`
	CreatedAt     time.Time `json:"createdAt"`
}

type Team struct {
	ID          string `json:"id"`
	OrgID       string `json:"orgId"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	// RoleID references the org role the team grants (roles.id); RoleName
	// is its joined name (views and ClusterRole naming).
	RoleID            string    `json:"roleId"`
	RoleName          string    `json:"roleName"`
	KeycloakGroupPath string    `json:"keycloakGroupPath"`
	CreatedAt         time.Time `json:"createdAt"`
}

type User struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"displayName"`
}

type Membership struct {
	UserID string `json:"userId"`
	OrgID  string `json:"orgId"`
	TeamID string `json:"teamId,omitempty"`
	RoleID string `json:"roleId"`
}

type ActorClass string

const (
	ActorClassHuman   ActorClass = "human"
	ActorClassMachine ActorClass = "machine"
	ActorClassUnknown ActorClass = "unknown"
)

type AuditEvent struct {
	ID           string          `json:"id"`
	OrgID        string          `json:"orgId"`
	Actor        string          `json:"actor"`
	ActorClass   ActorClass      `json:"-"`
	Impersonator string          `json:"impersonator,omitempty"`
	Action       string          `json:"action"`
	ObjectType   string          `json:"objectType"`
	ObjectID     string          `json:"objectId"`
	Payload      json.RawMessage `json:"payload,omitempty"`
	CreatedAt    time.Time       `json:"createdAt"`
}

type OutboxEvent struct {
	ID         int64           `json:"id"`
	OrgID      string          `json:"orgId"`
	EventType  string          `json:"eventType"`
	Payload    json.RawMessage `json:"payload"`
	OccurredAt time.Time       `json:"occurredAt"`
}

const (
	EventTenantCreated         = "tenant.created"
	EventTenantDeleting        = "tenant.deleting"
	EventTenantRestored        = "tenant.restored"
	EventTenantDeleted         = "tenant.deleted"
	EventTenantGitAuthResolved = "tenant.git.auth.resolved"
	EventTeamCreated           = "team.created"
	EventMembershipAdded       = "membership.added"
	EventMembershipRemoved     = "membership.removed"
	EventTeamDeleted           = "team.deleted"
	EventRoleCreated           = "role.created"
	EventRoleUpdated           = "role.updated"
	EventRoleDeleted           = "role.deleted"

	EventClusterCreated        = "cluster.created"
	EventClusterRegistered     = "cluster.registered"
	EventClusterRevoked        = "cluster.revoked"
	EventClusterCordoned       = "cluster.cordoned"
	EventClusterUncordoned     = "cluster.uncordoned"
	EventClusterDecommissioned = "cluster.decommissioned"
	EventClusterDeleted        = "cluster.deleted"
	EventCapabilitiesIngested  = "capabilities.ingested"

	// Kubectl gateway audit events (inari-kubeproxy data plane, plan §7.2):
	// appended to the outbox by kubeproxy on proxied-session open/close.
	EventClusterKubectlProxyOpen  = "cluster.kubectl_proxy_open"
	EventClusterKubectlProxyClose = "cluster.kubectl_proxy_close"

	EventCatalogItemUpserted          = "catalog.item_upserted"
	EventCatalogVisibilityChanged     = "catalog.visibility.changed"
	EventApprovalRequested            = "approval.requested"
	EventApprovalDecided              = "approval.decided"
	EventApprovalCancelled            = "approval.cancelled"
	EventApprovalExpired              = "approval.expired"
	EventApprovalConfigUpdated        = "approvals.config.updated"
	EventDeployRequested              = "deploy.requested"
	EventDeployTargetDenied           = "deploy.target_denied"
	EventInstanceCreated              = "instance.created"
	EventInstanceStatus               = "instance.status"
	EventInstanceUpgraded             = "instance.upgraded"
	EventInstanceUpdated              = "instance.updated"
	EventInstanceDeleted              = "instance.deleted"
	EventInstanceRolledBack           = "instance.rolled_back"
	EventVerificationRunStarted       = "verification.run_started"
	EventVerificationPassed           = "verification.passed"
	EventVerificationFailed           = "verification.failed"
	EventVerificationBlocked          = "verification.blocked"
	EventVerificationPromotionBlocked = "verification.promotion_blocked"

	// First-class addons (Feature C): lifecycle events from the addons
	// service plus health/sync folded from the status stream.
	EventAddonAdopted      = "addon.adopted"
	EventAddonUpdated      = "addon.updated"
	EventAddonPruneEnabled = "addon.prune_enabled"
	EventAddonDeleted      = "addon.deleted"
	EventAddonStatus       = "addon.status"

	EventCloudAccountRegistered   = "cloud_account.registered"
	EventCloudAccountValidated    = "cloud_account.validated"
	EventCloudAccountDeregistered = "cloud_account.deregistered"

	EventPolicyPackCreated    = "policy_pack.created"
	EventPolicyPackAssigned   = "policy_pack.assigned"
	EventPolicyPackUnassigned = "policy_pack.unassigned"
	EventPolicyPackDeleted    = "policy_pack.deleted"
	EventClusterSetCreated    = "cluster_set.created"
	EventClusterSetDeleted    = "cluster_set.deleted"
	EventExemptionRequested   = "exemption.requested"
	EventExemptionDecided     = "exemption.decided"

	EventExtensionRegistered   = "extension.registered"
	EventExtensionUnregistered = "extension.unregistered"
	EventExtensionStateChanged = "extension.state_changed"

	EventUserGitConnected    = "user_git.connected"
	EventUserGitDisconnected = "user_git.disconnected"
	EventUserGitCompromised  = "user_git.compromised"

	EventRolloutCreated       = "rollout.created"
	EventRolloutStarted       = "rollout.started"
	EventRolloutPaused        = "rollout.paused"
	EventRolloutResumed       = "rollout.resumed"
	EventRolloutCompleted     = "rollout.completed"
	EventRolloutFailed        = "rollout.failed"
	EventRolloutRolledBack    = "rollout.rolled_back"
	EventRolloutGateEntered   = "rollout.gate_entered"
	EventRolloutStageAdvanced = "rollout.stage_advanced"

	EventDriftDetected = "drift.detected"
	EventDriftResolved = "drift.resolved"

	EventRBACMappingsUpdated = "rbac.mappings.updated"

	EventSecretStoreCreated = "secretstore.created"
	EventSecretStoreUpdated = "secretstore.updated"
	EventSecretStoreDeleted = "secretstore.deleted"

	EventNotificationEndpointCreated = "notification_endpoint.created"
	EventNotificationEndpointUpdated = "notification_endpoint.updated"
	EventNotificationEndpointDeleted = "notification_endpoint.deleted"

	EventPlatformResourceStatus    = "platform_resource.status"
	EventPlatformResourceReconcile = "platform_resource.reconcile_requested"

	EventResourceTargetCreated      = "resource_target.created"
	EventResourceTargetUpdated      = "resource_target.updated"
	EventResourceTargetDeleted      = "resource_target.deleted"
	EventResourceTargetGrantChanged = "resource_target.grant_changed"
)

// ClusterState is the cluster lifecycle state (plan §5.11).
type ClusterState string

const (
	ClusterStatePendingApproval     ClusterState = "pending_approval"
	ClusterStatePendingRegistration ClusterState = "pending_registration"
	ClusterStateActive              ClusterState = "active"
	ClusterStateDegraded            ClusterState = "degraded"
	ClusterStateCordoned            ClusterState = "cordoned"
	ClusterStateDecommissioned      ClusterState = "decommissioned"
	ClusterStateRevoked             ClusterState = "revoked"
)

// Cluster is a registered tenant cluster. It never holds a kubeconfig —
// identity is the per-cluster Keycloak OIDC client only (plan §5.2, §5.10).
type Cluster struct {
	ID                 string            `json:"id"`
	OrgID              string            `json:"orgId"`
	Name               string            `json:"name"`
	KubernetesVersion  string            `json:"kubernetesVersion,omitempty"`
	Distribution       string            `json:"distribution,omitempty"` // e.g. "eks", "kind" (agent-reported)
	OIDCIssuerURL      string            `json:"oidcIssuerUrl,omitempty"`
	Labels             map[string]string `json:"labels,omitempty"`
	KeycloakClientID   string            `json:"keycloakClientId,omitempty"`
	State              ClusterState      `json:"state"`
	CapabilityChecksum string            `json:"capabilityChecksum,omitempty"`
	ConnectedAt        *time.Time        `json:"connectedAt,omitempty"`
	LastSeenAt         *time.Time        `json:"lastSeenAt,omitempty"`
	CreatedAt          time.Time         `json:"createdAt"`
	// AgentVersion is the inari-agent version last reported on the
	// handshake (persisted as clusters.agent_version).
	AgentVersion string `json:"agentVersion,omitempty"`
	// AgentCompat is the platform's compatibility assessment of the
	// running agent, computed at read time from the platform-declared
	// agent supportedRange/recommended; nil when the platform declares no
	// agent compatibility policy.
	AgentCompat *AgentCompatStatus `json:"agentCompat,omitempty"`
}

// AgentCompatStatus is the computed compatibility assessment of a cluster's
// running inari-agent against the platform's declared compatibility window
// (inari-platform chart agent.supportedRange / agent.recommended).
type AgentCompatStatus struct {
	// Supported reports whether the running agent version is inside the
	// platform's declared supported range (or legacy N/N−1 window).
	Supported bool `json:"supported"`
	// RecommendedVersion is the agent version the platform recommends for
	// install/upgrade; empty when none is declared.
	RecommendedVersion string `json:"recommendedVersion,omitempty"`
	// UpgradeAvailable reports whether the running agent is behind the
	// recommended version.
	UpgradeAvailable bool `json:"upgradeAvailable"`
}

// ClusterAccessInfo is everything a developer needs to build a kubelogin
// exec-credential kubeconfig for a tenant cluster (plan §5.4, §7.2). It
// carries no secrets and no API-server URL — the hub never learns tenant
// endpoints (pull-only); the user supplies --server, or the gateway form is
// used for private clusters.
type ClusterAccessInfo struct {
	IssuerURL       string `json:"issuerUrl"`
	KubectlClientID string `json:"kubectlClientId"`
	Audience        string `json:"audience"`
	Organization    string `json:"organization"`
	// KubectlAccessEnabled is the kubectl_access.enabled feature-flag state.
	KubectlAccessEnabled bool `json:"kubectlAccessEnabled"`
	// ProxyURL is the inari-kubeproxy gateway base URL for this cluster
	// (empty when the gateway is not deployed).
	ProxyURL string `json:"proxyUrl,omitempty"`
	// TunnelAvailable reports a live tunnel-agent session (kubeproxy
	// heartbeat row within the freshness window).
	TunnelAvailable bool `json:"tunnelAvailable"`
	// TunnelUnavailableReason explains a false TunnelAvailable (agent not
	// upgraded, gateway not deployed, flag off).
	TunnelUnavailableReason string `json:"tunnelUnavailableReason,omitempty"`
}

// RegistrationToken is a one-time, TTL'd bootstrap credential. Only the
// SHA-256 hash is persisted; the plaintext is returned once at issuance.
type RegistrationToken struct {
	ID        string     `json:"id"`
	ClusterID string     `json:"clusterId"`
	ExpiresAt time.Time  `json:"expiresAt"`
	UsedAt    *time.Time `json:"usedAt,omitempty"`
	CreatedBy string     `json:"createdBy"`
	CreatedAt time.Time  `json:"createdAt"`
}

// Capability kinds discovered by the agent (mirror of the inari-api
// CapabilityKind enum; kept as local strings behind the module interface).
type CapabilityKind string

const (
	CapabilityKindCRD                CapabilityKind = "crd"
	CapabilityKindOLMCSV             CapabilityKind = "olm-csv"
	CapabilityKindCrossplaneXRD      CapabilityKind = "crossplane-xrd"
	CapabilityKindCrossplaneProvider CapabilityKind = "crossplane-provider"
	CapabilityKindKRORGD             CapabilityKind = "kro-rgd"
	CapabilityKindHelmRelease        CapabilityKind = "helm-release"
	CapabilityKindClusterAddon       CapabilityKind = "cluster-addon"
	CapabilityKindClusterMetadata    CapabilityKind = "cluster-metadata"
)

// ManagementMode classifies brownfield resources (plan §5.3).
type ManagementMode string

const (
	ManagementModeAdopt       ManagementMode = "adopt"
	ManagementModeObserveOnly ManagementMode = "observe-only"
	ManagementModeIgnore      ManagementMode = "ignore"
)

// CapabilityAction distinguishes upserts from removals.
type CapabilityAction string

const (
	CapabilityActionUpsert CapabilityAction = "upsert"
	CapabilityActionDelete CapabilityAction = "delete"
)

// Capability is one versioned discovered capability record (plan §5.9).
type Capability struct {
	ID             string          `json:"id"`
	ClusterID      string          `json:"clusterId"`
	Kind           CapabilityKind  `json:"kind"`
	Name           string          `json:"name"`
	Group          string          `json:"group,omitempty"`
	Version        string          `json:"version,omitempty"`
	Schema         json.RawMessage `json:"schema,omitempty"`
	UIHints        json.RawMessage `json:"uiHints,omitempty"`
	ManagementMode ManagementMode  `json:"managementMode"`
	FirstSeenAt    time.Time       `json:"firstSeenAt"`
	LastSeenAt     time.Time       `json:"lastSeenAt"`
	DeletedAt      *time.Time      `json:"deletedAt,omitempty"`
}

// CapabilityItem is one item in a capability-update ingest batch.
type CapabilityItem struct {
	Kind           CapabilityKind
	Name           string
	Group          string
	Version        string
	Schema         json.RawMessage
	UIHints        json.RawMessage
	ManagementMode ManagementMode
	Action         CapabilityAction
}

// CapabilityIngest is one incremental capability-update event to persist.
// Framed full syncs use IngestChunk/FinalizeSync instead, so there is no
// FullSync flag here.
type CapabilityIngest struct {
	Items         []CapabilityItem
	StateChecksum string
}

// CommandStatus is the lifecycle of a dispatched agent command.
type CommandStatus string

const (
	CommandStatusPending   CommandStatus = "pending"
	CommandStatusDelivered CommandStatus = "delivered"
	CommandStatusAcked     CommandStatus = "acked"
	CommandStatusNacked    CommandStatus = "nacked"
)

// AgentCommand is a durable per-agent queue entry. The ID is the
// idempotency key (at-least-once delivery, plan §5.2).
type AgentCommand struct {
	ID            string          `json:"id"`
	ClusterID     string          `json:"clusterId"`
	Type          string          `json:"type"`
	Payload       json.RawMessage `json:"payload"`
	Status        CommandStatus   `json:"status"`
	Attempts      int             `json:"attempts"`
	ResultMessage string          `json:"resultMessage,omitempty"`
	CreatedAt     time.Time       `json:"createdAt"`
	UpdatedAt     time.Time       `json:"updatedAt"`
}

// ClusterPayload is the outbox payload for cluster lifecycle events.
type ClusterPayload struct {
	OrgID     string `json:"orgId"`
	ClusterID string `json:"clusterId"`
	Name      string `json:"name,omitempty"`
}

// KubectlProxyPayload is the outbox payload for cluster.kubectl_proxy_open/
// close events written by inari-kubeproxy.
type KubectlProxyPayload struct {
	OrgID        string `json:"orgId"`
	ClusterID    string `json:"clusterId"`
	ConnectionID string `json:"connectionId"`
	UserID       string `json:"userId"`
	Method       string `json:"method,omitempty"`
	Path         string `json:"path,omitempty"`
	// Close-only fields.
	DurationMs int64  `json:"durationMs,omitempty"`
	BytesIn    int64  `json:"bytesIn,omitempty"`
	BytesOut   int64  `json:"bytesOut,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// CapabilitiesIngestedPayload summarizes one persisted capability update.
type CapabilitiesIngestedPayload struct {
	OrgID         string `json:"orgId"`
	ClusterID     string `json:"clusterId"`
	Upserted      int    `json:"upserted"`
	Deleted       int    `json:"deleted"`
	FullSync      bool   `json:"fullSync"`
	StateChecksum string `json:"stateChecksum"`
}

// CatalogSource identifies which catalog source an item came from
// (plan §5.5); "template" marks software-template items (M8 scaffolding).
type CatalogSource string

const (
	CatalogSourceDiscovered CatalogSource = "discovered"
	CatalogSourceCurated    CatalogSource = "curated"
	CatalogSourcePlatform   CatalogSource = "platform"
	CatalogSourceTemplate   CatalogSource = "template"
)

// ApprovalPolicy gates deploy requests per catalog item (plan §5.2).
type ApprovalPolicy string

const (
	ApprovalPolicyAuto          ApprovalPolicy = "auto"
	ApprovalPolicyPeer          ApprovalPolicy = "peer"
	ApprovalPolicyPlatformAdmin ApprovalPolicy = "platform-admin"
)

func (p ApprovalPolicy) Valid() bool {
	switch p {
	case ApprovalPolicyAuto, ApprovalPolicyPeer, ApprovalPolicyPlatformAdmin:
		return true
	}
	return false
}

// ApprovalThreshold stores a numeric condition (e.g. estimated cost) and the
// policy to apply above Gt. Runtime threshold evaluation is not yet wired.
type ApprovalThreshold struct {
	Kind   string         `json:"kind"` // e.g. "cost"
	Gt     float64        `json:"gt"`
	Policy ApprovalPolicy `json:"policy"`
}

// ApproverGroup stores a named set of subject identifiers. Runtime approver
// group resolution is not yet wired.
type ApproverGroup struct {
	Name     string   `json:"name"`
	Subjects []string `json:"subjects"`
}

// AutoApproveRule stores a kind/item-ID match rule. Runtime auto-approval
// evaluation is not yet wired.
type AutoApproveRule struct {
	Kind    string   `json:"kind"` // e.g. "catalog_item"
	ItemIDs []string `json:"itemIds"`
}

// ApprovalConfig is the per-org approval settings record (Settings design §2),
// persisted as a JSONB blob. Defaults apply only without a stored row, and an
// update replaces the whole record. IAMFourEyes is disabled by default and
// gates only changes already classified as high-risk by the IAM planner.
type ApprovalConfig struct {
	DefaultPolicy  ApprovalPolicy      `json:"defaultPolicy"`
	ApprovalTTL    string              `json:"approvalTtl"` // Go duration string
	Thresholds     []ApprovalThreshold `json:"thresholds,omitempty"`
	ApproverGroups []ApproverGroup     `json:"approverGroups,omitempty"`
	AutoApprove    []AutoApproveRule   `json:"autoApprove,omitempty"`
	IAMFourEyes    bool                `json:"iamFourEyes,omitempty"`
}

// TTLDuration parses ApprovalTTL as a Go duration.
func (c *ApprovalConfig) TTLDuration() (time.Duration, error) {
	return time.ParseDuration(c.ApprovalTTL)
}

// ApprovalConfigRecord is the effective per-org config; UpdatedAt is nil
// when the org has no stored row and defaults apply.
type ApprovalConfigRecord struct {
	OrgID     string         `json:"orgId"`
	Config    ApprovalConfig `json:"config"`
	UpdatedAt *time.Time     `json:"updatedAt,omitempty"`
}

// ApprovalConfigPayload is the audit/outbox payload for
// EventApprovalConfigUpdated, carrying the before/after effective configs.
type ApprovalConfigPayload struct {
	OrgID  string          `json:"orgId"`
	Before *ApprovalConfig `json:"before"`
	After  *ApprovalConfig `json:"after"`
}

// CapabilityRef points a discovered-source catalog item at its capability.
type CapabilityRef struct {
	Kind  CapabilityKind `json:"kind"`
	Group string         `json:"group,omitempty"`
	Name  string         `json:"name"`
}

// CatalogItem is the normalized catalog entry (plan §5.9).
type CatalogItem struct {
	ID          string        `json:"id"`
	Source      CatalogSource `json:"source"`
	SourceID    string        `json:"sourceId,omitempty"`
	TrustTier   string        `json:"trustTier,omitempty"`
	Unsigned    bool          `json:"unsigned,omitempty"`
	Name        string        `json:"name"`
	DisplayName string        `json:"displayName"`
	Description string        `json:"description"`
	// Category is the package.yaml facet (e.g. "database", "observability");
	// empty for items that declare none and for discovered projections.
	Category string `json:"category,omitempty"`
	// OrgID is the owning tenant for org-scoped items (e.g. scaffolded
	// components); empty for global curated/platform items. The outbox
	// payload carries it so the tuple writer grants the org parent tuple.
	OrgID             string         `json:"orgId,omitempty"`
	SourceFingerprint string         `json:"-"`
	SourceGeneration  int64          `json:"-"`
	SnapshotPresent   bool           `json:"-"`
	CapabilityRef     *CapabilityRef `json:"capabilityRef,omitempty"`
	OCIRef            string         `json:"ociRef,omitempty"`
	ApprovalPolicy    ApprovalPolicy `json:"approvalPolicy"`
	CreatedAt         time.Time      `json:"createdAt"`
}

// Catalog sort values accepted by the browse API (whitelisted server-side;
// never raw column names from the client).
const (
	CatalogSortName     = "name"
	CatalogSortNameDesc = "name-desc"
	CatalogSortNewest   = "newest"
	CatalogSortOldest   = "oldest"
)

// CatalogListOptions are the browse filters/sort/pagination for the catalog
// list endpoint (ADR-0009). Limit 0 means "no pagination" (full result).
type CatalogListOptions struct {
	Query     string // free-text over name/display_name/description
	Source    string
	SourceID  string
	TrustTier string
	Category  string
	// ClusterID intersects discovered capabilities ("what can I run here?").
	ClusterID string
	Sort      string
	Limit     int
	Offset    int
}

// TrustedSourceStatus is the persisted health and last-good marker for one
// configured source. SnapshotAgeSeconds is computed at read time.
type TrustedSourceStatus struct {
	Kind                string     `json:"kind"`
	SourceID            string     `json:"sourceId"`
	IndexRef            string     `json:"indexRef,omitempty"`
	TrustTier           string     `json:"trustTier,omitempty"`
	Unsigned            bool       `json:"unsigned,omitempty"`
	Fingerprint         string     `json:"-"`
	State               string     `json:"state"`
	Generation          int64      `json:"generation"`
	ItemCount           int        `json:"itemCount"`
	LastAttemptAt       *time.Time `json:"lastAttemptAt,omitempty"`
	LastSuccessAt       *time.Time `json:"lastSuccessAt,omitempty"`
	SnapshotAgeSeconds  int64      `json:"snapshotAgeSeconds"`
	LastGoodIndexRef    string     `json:"lastGoodIndexRef,omitempty"`
	LastGoodIndexDigest string     `json:"lastGoodIndexDigest,omitempty"`
	LastErrorCode       string     `json:"lastErrorCode,omitempty"`
	LastError           string     `json:"lastError,omitempty"`
}

// CatalogItemVersion is one versioned revision of an item with its OpenAPI
// v3 schema, UI hints, and payload (RGD YAML / platform app ref).
type CatalogItemVersion struct {
	ID              string          `json:"id"`
	ItemID          string          `json:"itemId"`
	Version         string          `json:"version"`
	PackageVersion  string          `json:"packageVersion,omitempty"`
	Channel         string          `json:"channel"`
	ArtifactRef     string          `json:"artifactRef,omitempty"`
	ArtifactDigest  string          `json:"artifactDigest,omitempty"`
	ChartRef        string          `json:"chartRef,omitempty"`
	ChartDigest     string          `json:"chartDigest,omitempty"`
	SnapshotPresent bool            `json:"-"`
	Schema          json.RawMessage `json:"schema,omitempty"`
	UIHints         json.RawMessage `json:"uiHints,omitempty"`
	Payload         json.RawMessage `json:"payload,omitempty"`
}

// VisibilityRule scopes a catalog item to tenants/clusters ("*" = all).
type VisibilityRule struct {
	ItemID    string `json:"itemId"`
	OrgID     string `json:"orgId"`
	ClusterID string `json:"clusterId"`
}

// VersionPin pins a tenant to a specific catalog item version.
type VersionPin struct {
	OrgID   string `json:"orgId"`
	ItemID  string `json:"itemId"`
	Version string `json:"version"`
}

// CatalogVisibilityPayload is the audit payload for catalog.visibility.changed.
type CatalogVisibilityPayload struct {
	OrgID  string `json:"orgId"`
	ItemID string `json:"itemId"`
	Before bool   `json:"before"`
	After  bool   `json:"after"`
}

// Approval states.
const (
	ApprovalStatePending   = "pending"
	ApprovalStateApproved  = "approved"
	ApprovalStateRejected  = "rejected"
	ApprovalStateCancelled = "cancelled"
	ApprovalStateExpired   = "expired"
)

// Lifecycle approval actions (plan §5.11/§5.12): generic approval-gated
// control-plane operations that are not catalog deploys.
const (
	ApprovalActionTenantZoneVend         = "tenant_zone.vend"
	ApprovalActionTenantZoneDecommission = "tenant_zone.decommission"
	ApprovalActionRolloutStageGate       = "rollout.stage_gate"
	ApprovalActionTenantDecommission     = "tenant.decommission"
	ApprovalActionIAMApply               = "iam.apply"
)

// ApprovalRequest gates one deploy request (plan §5.2). Name, Namespace,
// OwnerTeam, Channel and InstanceID carry the deploy context so an approved
// request can be resumed by the orchestrator without the caller re-issuing
// the deploy (M3); InstanceID is set for upgrade approvals. For lifecycle
// approvals (Action set, ItemID empty), Spec carries the action context.
type ApprovalRequest struct {
	ID         string          `json:"id"`
	OrgID      string          `json:"orgId"`
	ItemID     string          `json:"itemId"`
	Version    string          `json:"version"`
	ClusterID  string          `json:"clusterId"`
	Spec       json.RawMessage `json:"spec"`
	Requester  string          `json:"requester"`
	Approver   string          `json:"approver,omitempty"`
	State      string          `json:"state"`
	Reason     string          `json:"reason,omitempty"`
	Name       string          `json:"name,omitempty"`
	Namespace  string          `json:"namespace,omitempty"`
	OwnerTeam  string          `json:"ownerTeam,omitempty"`
	Channel    string          `json:"channel,omitempty"`
	InstanceID string          `json:"instanceId,omitempty"`
	Action     string          `json:"action,omitempty"`
	// RepoID carries the deploy-time repo selector through the approval
	// gate so the resumed deploy commits to the same repo (Feature A).
	RepoID string `json:"repoId,omitempty"`
	// ArtifactDigest is the admitted application pin carried through approval
	// resume. It is internal execution context, not a mutable API field.
	ArtifactDigest   string     `json:"-"`
	DeploymentPlanID string     `json:"-"`
	CreatedAt        time.Time  `json:"createdAt"`
	DecidedAt        *time.Time `json:"decidedAt,omitempty"`
	ExpiresAt        *time.Time `json:"expiresAt,omitempty"`
	CancelledBy      string     `json:"cancelledBy,omitempty"`
}

// InstanceState is the resource instance lifecycle (plan §5.11).
type InstanceState string

const (
	InstanceStatePending   InstanceState = "pending"
	InstanceStateDeploying InstanceState = "deploying"
	InstanceStateRunning   InstanceState = "running"
	InstanceStateUpgrading InstanceState = "upgrading"
	InstanceStateDegraded  InstanceState = "degraded"
	InstanceStateFailed    InstanceState = "failed"
	InstanceStateDeleting  InstanceState = "deleting"
)

// ResourceRef identifies the cluster resource backing an instance, as
// reported by the agent in status-update events.
type ResourceRef struct {
	Group     string `json:"group,omitempty"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

// ResourceInstance is one deployed catalog item on a cluster (plan §5.9).
type ResourceInstance struct {
	ID                  string          `json:"id"`
	UID                 string          `json:"uid"`
	OrgID               string          `json:"orgId"`
	ClusterID           string          `json:"clusterId"`
	CatalogItemID       string          `json:"catalogItemId"`
	Version             string          `json:"version"`
	ArtifactDigest      string          `json:"artifactDigest,omitempty"`
	OwnerTeam           string          `json:"ownerTeam"`
	Spec                json.RawMessage `json:"spec"`
	ResourceRef         ResourceRef     `json:"resourceRef"`
	Health              string          `json:"health"`
	SyncState           string          `json:"syncState,omitempty"`
	StatusMessage       string          `json:"statusMessage,omitempty"`
	State               InstanceState   `json:"state"`
	ManagementMode      ManagementMode  `json:"managementMode"`
	CommitSHA           string          `json:"commitSha,omitempty"`
	ObservedRevision    string          `json:"observedRevision,omitempty"`
	SyncOperationID     string          `json:"syncOperationId,omitempty"`
	SyncOperationPhase  string          `json:"syncOperationPhase,omitempty"`
	OperationFinishedAt *time.Time      `json:"operationFinishedAt,omitempty"`
	PRURL               string          `json:"prUrl,omitempty"`
	// RepoID is the tenant_git_repos row this instance's manifests were
	// committed to (Feature A). Empty predates the column; readers fall
	// back to the cluster's baseline binding.
	RepoID     string    `json:"repoId,omitempty"`
	Generation int       `json:"generation"`
	CreatedAt  time.Time `json:"createdAt"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

// CommitPolicy selects direct commit vs pull request (plan §11.2).
type CommitPolicy string

const (
	CommitPolicyDirect      CommitPolicy = "direct"
	CommitPolicyPullRequest CommitPolicy = "pull_request"
)

// GitHubAppSecretRef references an ESO-rendered Secret holding a tenant's
// BYO GitHub App private key. Only the reference is stored — key material
// stays cluster-side via ESO mounts (ADR-0004, plan §12.1).
type GitHubAppSecretRef struct {
	SecretName string `json:"secretName"`
	Namespace  string `json:"namespace"`
	Key        string `json:"key"` // data key inside the Secret, e.g. "private-key.pem"
}

// GitHubAppConfig is a tenant's BYO GitHub App credential reference
// (model B override). The private key itself is never stored.
type GitHubAppConfig struct {
	AppID          int64               `json:"appId"`
	InstallationID int64               `json:"installationId"`
	KeyRef         *GitHubAppSecretRef `json:"keyRef"`
	// APIBase targets a GitHub Enterprise host (https://<host>/api/v3);
	// empty means https://api.github.com.
	APIBase string `json:"apiBase,omitempty"`
}

// TenantGitConfig is the per-tenant git target + policy for the
// platform-owned <tenant>-inari-state repository.
type TenantGitConfig struct {
	OrgID        string       `json:"orgId"`
	Repo         string       `json:"repo"`
	CommitPolicy CommitPolicy `json:"commitPolicy"`
	BaseBranch   string       `json:"baseBranch"`
	// ScaffoldGitOrg overrides the platform-wide scaffold git org for this
	// tenant (M8.W6); empty falls back to INARI_SCAFFOLD_GIT_ORG.
	ScaffoldGitOrg string `json:"scaffoldGitOrg,omitempty"`
	// GitHubApp is the optional BYO GitHub App override (model B); when
	// nil the platform app + per-org installation is used (model A).
	GitHubApp *GitHubAppConfig `json:"githubApp,omitempty"`
	// UserTemplateFallback is the policy for user-scoped scaffold templates
	// when the initiating user has no connected git identity (M8.W6):
	// "block" (default/empty) rejects the run with a connect-account deep
	// link; "platform_app" routes the run's git writes through the platform
	// app (audited via scaffold.git.fallback). Platform-engineer-only
	// configuration; an omitted value preserves the stored policy.
	UserTemplateFallback string `json:"userTemplateFallback,omitempty"`
	// ClearGitHubApp is a transient write-time signal (never persisted or
	// serialized): remove the tenant's BYO override, reverting to model A.
	// Plain nil GitHubApp keeps the stored reference (TZF-safe).
	ClearGitHubApp bool `json:"-"`
}

// GitRepoProvider identifies the git hosting provider for a repo row.
// Only GitHub is implemented today; GitLab/Forgejo are reserved (plan
// risk #7) and arrive with their webhook adapters in Phase 4.
type GitRepoProvider string

const (
	GitRepoProviderGitHub GitRepoProvider = "github"
)

// GitRepoScope marks a repo as a platform baseline or a team-owned repo.
type GitRepoScope string

const (
	GitRepoScopePlatform GitRepoScope = "platform"
	GitRepoScopeTeam     GitRepoScope = "team"
)

// TenantGitRepo is one registered GitOps state repo in an org's registry
// (Feature A). Platform-scope repos are baselines (readable by every org
// member, writable by the platform team); team-scope repos are owned by a
// single team. The per-repo GitHubApp is an optional BYO override on top of
// the org/platform app (same credential-reference model as TenantGitConfig).
type TenantGitRepo struct {
	ID       string          `json:"id"`
	OrgID    string          `json:"orgId"`
	Name     string          `json:"name"`
	Repo     string          `json:"repo"` // e.g. myorg/team-a-gitops
	Provider GitRepoProvider `json:"provider"`
	Scope    GitRepoScope    `json:"scope"`
	// TeamID is the owning team for team-scope repos; empty for platform
	// repos or after the owning team is deleted (ON DELETE SET NULL).
	TeamID       string       `json:"teamId,omitempty"`
	CommitPolicy CommitPolicy `json:"commitPolicy"`
	BaseBranch   string       `json:"baseBranch"`
	// IsDefault picks the org's fallback repo (new clusters, back-compat
	// proxy for TenantGitConfig.Repo). At most one per org.
	IsDefault bool `json:"isDefault"`
	// GitHubApp is the optional per-repo BYO override; nil falls back to
	// the org-wide app, then the platform app.
	GitHubApp *GitHubAppConfig `json:"githubApp,omitempty"`
	// ClearGitHubApp is a transient write-time signal (never persisted or
	// serialized): remove this repo's BYO override. Plain nil GitHubApp
	// keeps the stored reference.
	ClearGitHubApp bool `json:"-"`
	// WebhookURL is the ingress URL registered with the provider
	// (EnsureWebhook); empty when no hook is provisioned. The per-repo
	// webhook secret is envelope-encrypted on the row and never leaves
	// the server.
	WebhookURL string `json:"webhookUrl,omitempty"`
	// WebhookExternalID is the provider-side hook ID (patch/delete
	// target); empty when no hook is provisioned.
	WebhookExternalID string    `json:"-"`
	CreatedAt         time.Time `json:"createdAt"`
	UpdatedAt         time.Time `json:"updatedAt"`
}

// GitRepoRefCounts reports how many live workloads reference a repo row;
// the unregister guard (Feature A, decision 6) hard-blocks on any non-zero
// count unless forced. Instances attribute to a repo through their
// cluster's baseline_repo_id binding (instances carry no repo column yet);
// addons reference repo_id directly; clusters are bound baselines.
type GitRepoRefCounts struct {
	Instances int `json:"instances"`
	Addons    int `json:"addons"`
	Clusters  int `json:"clusters"`
}

// Total reports the sum of all reference counts.
func (c GitRepoRefCounts) Total() int { return c.Instances + c.Addons + c.Clusters }

// AddonState is the lifecycle of a cluster addon (Feature C).
type AddonState string

const (
	AddonStateDiscovered   AddonState = "discovered"
	AddonStateAdopting     AddonState = "adopting"
	AddonStateManaged      AddonState = "managed"
	AddonStateUpdateFailed AddonState = "update_failed"
)

// AddonDeployMode selects single-cluster Application vs fleet-wide
// ApplicationSet rendering.
type AddonDeployMode string

const (
	AddonDeployModeApplication    AddonDeployMode = "application"
	AddonDeployModeApplicationSet AddonDeployMode = "applicationset"
)

// SourceKind discriminates the composition type inside a SourceDescriptor.
type SourceKind string

const (
	SourceKindHelm       SourceKind = "helm"
	SourceKindKRO        SourceKind = "kro"
	SourceKindCrossplane SourceKind = "crossplane"
	SourceKindManifests  SourceKind = "manifests"
	SourceKindKustomize  SourceKind = "kustomize"
)

// SourceDescriptor describes how a workload's resources are composed. The
// renderer ingests a descriptor and always emits ArgoCD
// Application/ApplicationSet manifests plus supporting files — exactly one
// of the kind-specific payloads is set, matching Kind.
type SourceDescriptor struct {
	Kind       SourceKind       `json:"kind"`
	Helm       *HelmSource      `json:"helm,omitempty"`
	KRO        *KROSource       `json:"kro,omitempty"`
	Crossplane *XPSource        `json:"crossplane,omitempty"`
	Manifests  *ManifestSource  `json:"manifests,omitempty"`
	Kustomize  *KustomizeSource `json:"kustomize,omitempty"`
}

// HelmSource is a direct upstream chart: the Application's spec.source
// points at the upstream helm repo/chart/version with git-managed values.
type HelmSource struct {
	RepoURL   string `json:"repoUrl"`
	Chart     string `json:"chart"`
	Version   string `json:"version"`
	Digest    string `json:"digest,omitempty"`
	ValuesRef string `json:"valuesRef,omitempty"` // git path of the values file
}

// KROSource is a stacked composite: the renderer materializes the KRO
// instance manifest into the repo; the Application source is the git path.
type KROSource struct {
	RGDRef   string          `json:"rgdRef"`
	Instance json.RawMessage `json:"instance,omitempty"`
}

// XPSource is Crossplane managed resources / claims materialized into the
// repo.
type XPSource struct {
	Manifests json.RawMessage `json:"manifests,omitempty"`
}

// ManifestSource is plain (optionally parameterized) YAML materialized into
// the repo.
type ManifestSource struct {
	Inline json.RawMessage   `json:"inline,omitempty"`
	Params map[string]string `json:"params,omitempty"`
}

// KustomizeSource is kustomized YAML materialized into the repo.
type KustomizeSource struct {
	Path     string   `json:"path"`
	Overlays []string `json:"overlays,omitempty"`
}

// AddonScope identifies whether an addon row targets one cluster or a fleet.
type AddonScope string

const (
	AddonScopeFleet   AddonScope = "fleet"
	AddonScopeCluster AddonScope = "cluster"
)

// ClusterAddon is one addon on one cluster or an explicit fleet-wide row.
// ClusterID="*" remains the domain/API projection for fleet rows; PostgreSQL
// stores scope=fleet and cluster_id=NULL instead of the sentinel. Discovered
// rows come from the agent's addon scanner; adopted/managed rows are rendered
// into RepoID and synced by ArgoCD.
type ClusterAddon struct {
	ID          string           `json:"id"`
	OrgID       string           `json:"orgId"`
	Scope       AddonScope       `json:"scope"`
	ClusterID   string           `json:"clusterId"` // '*' for fleet rows at the domain/API boundary
	CatalogItem string           `json:"catalogItem"`
	State       AddonState       `json:"state"`
	DeployMode  AddonDeployMode  `json:"deployMode"`
	RepoID      string           `json:"repoId,omitempty"`
	RepoPath    string           `json:"repoPath,omitempty"`
	Source      SourceDescriptor `json:"source"`
	// ChartVersion is denormalized from Source for the version dropdown UX.
	ChartVersion string          `json:"chartVersion,omitempty"`
	Values       json.RawMessage `json:"values,omitempty"`
	ArgoCDApp    string          `json:"argocdApp,omitempty"`
	Health       string          `json:"health,omitempty"`
	Sync         string          `json:"sync,omitempty"`
	// CommitSHA/PRURL record the latest git write per the repo's commit
	// policy (PR URL for pull_request policy, commit SHA otherwise).
	CommitSHA string `json:"commitSha,omitempty"`
	PRURL     string `json:"prUrl,omitempty"`
	// PruneEnabled flips only via the explicit human enable-prune action
	// (decision 2): adoption registers with prune OFF + take-ownership.
	PruneEnabled bool `json:"pruneEnabled"`
	// Namespace is the ArgoCD destination namespace (persisted so
	// update/enable-prune/fleet re-renders reproduce the adopt-time choice).
	Namespace string `json:"namespace,omitempty"`
	// ClusterSelector is the server-side label query (equality match) for
	// ApplicationSet fleet rows; nil/empty selects all of the org's
	// clusters. Membership is evaluated by Inari, never ArgoCD (decision 8).
	ClusterSelector map[string]string `json:"clusterSelector,omitempty"`
	// DiscoveredMeta holds what the scanner saw (release name, namespace,
	// detected version).
	DiscoveredMeta json.RawMessage `json:"discoveredMeta,omitempty"`
	CreatedAt      time.Time       `json:"createdAt"`
	UpdatedAt      time.Time       `json:"updatedAt"`
}

// IsFleet reports whether the row has fleet semantics, including legacy
// in-memory fixtures that predate the explicit Scope field.
func (a *ClusterAddon) IsFleet() bool {
	return a != nil && (a.Scope == AddonScopeFleet || (a.Scope == "" && a.ClusterID == "*"))
}

// GitProviderStatus reports the health of a tenant's git provider auth.
type GitProviderStatus struct {
	State          string    `json:"state"` // ok|not_installed|invalid_credentials|rate_limited|unknown
	AuthModel      string    `json:"authModel"`
	InstallationID int64     `json:"installationId,omitempty"`
	APIBase        string    `json:"apiBase,omitempty"`
	CheckedAt      time.Time `json:"checkedAt"`
}

// CatalogItemPayload is the outbox payload for EventCatalogItemUpserted.
type CatalogItemPayload struct {
	OrgID  string `json:"orgId"` // owning org; empty for global curated/platform items
	ItemID string `json:"itemId"`
	Source string `json:"source"`
}

// ApprovalPayload is the outbox payload for approval events.
type ApprovalPayload struct {
	OrgID      string `json:"orgId"`
	ApprovalID string `json:"approvalId"`
	ItemID     string `json:"itemId"`
	State      string `json:"state"`
}

// DeployRequestedPayload is the outbox payload for EventDeployRequested.
type DeployRequestedPayload struct {
	OrgID          string `json:"orgId"`
	InstanceID     string `json:"instanceId"`
	ItemID         string `json:"itemId"`
	ClusterID      string `json:"clusterId"`
	Version        string `json:"version"`
	ArtifactDigest string `json:"artifactDigest,omitempty"`
	CommitSHA      string `json:"commitSha,omitempty"`
	PRURL          string `json:"prUrl,omitempty"`
	// Git auth attribution for the deploy's write (hybrid git app model).
	AuthModel      string `json:"authModel,omitempty"`
	InstallationID int64  `json:"installationId,omitempty"`
	APIBase        string `json:"apiBase,omitempty"`
	// RepoID/Repo identify the tenant_git_repos row + slug the deploy
	// committed to (Feature A); empty predates the registry selector.
	RepoID string `json:"repoId,omitempty"`
	Repo   string `json:"repo,omitempty"`
}

// InstancePayload is the outbox payload for instance lifecycle events.
type InstancePayload struct {
	OrgID               string     `json:"orgId"`
	InstanceID          string     `json:"instanceId"`
	InstanceUID         string     `json:"instanceUid,omitempty"`
	ItemID              string     `json:"itemId"`
	ClusterID           string     `json:"clusterId"`
	Version             string     `json:"version,omitempty"`
	Health              string     `json:"health,omitempty"`
	ArtifactDigest      string     `json:"artifactDigest,omitempty"`
	ObservedRevision    string     `json:"observedRevision,omitempty"`
	SyncOperationID     string     `json:"syncOperationId,omitempty"`
	SyncOperationPhase  string     `json:"syncOperationPhase,omitempty"`
	OperationFinishedAt *time.Time `json:"operationFinishedAt,omitempty"`
}

// AddonPayload is the outbox payload for addon lifecycle/status events
// (Feature C). ClusterID is the owning cluster, or "*" for fleet-wide
// ApplicationSet rows.
type AddonPayload struct {
	OrgID       string `json:"orgId"`
	AddonID     string `json:"addonId"`
	CatalogItem string `json:"catalogItem"`
	ClusterID   string `json:"clusterId"`
	Version     string `json:"version,omitempty"`
	CommitSHA   string `json:"commitSha,omitempty"`
	PRURL       string `json:"prUrl,omitempty"`
	RepoID      string `json:"repoId,omitempty"`
	Health      string `json:"health,omitempty"`
	Sync        string `json:"sync,omitempty"`
}

// PlatformResourceKind is one control-plane-owned platform object kind
// (plan §5.2, M7): what the tenant zone factory provisions per tenant.
type PlatformResourceKind string

const (
	PlatformKindKeycloakRealm   PlatformResourceKind = "keycloak-realm"
	PlatformKindKeycloakClient  PlatformResourceKind = "keycloak-client"
	PlatformKindDNSZone         PlatformResourceKind = "dns-zone"
	PlatformKindTenantNamespace PlatformResourceKind = "tenant-namespace"
)

func (k PlatformResourceKind) Valid() bool {
	switch k {
	case PlatformKindKeycloakRealm, PlatformKindKeycloakClient, PlatformKindDNSZone, PlatformKindTenantNamespace:
		return true
	}
	return false
}

// PlatformResourceStatus is the reconciler-reported state of a platform resource.
type PlatformResourceStatus string

const (
	PlatformStatusReady       PlatformResourceStatus = "ready"
	PlatformStatusReconciling PlatformResourceStatus = "reconciling"
	PlatformStatusFailed      PlatformResourceStatus = "failed"
)

func (s PlatformResourceStatus) Valid() bool {
	switch s {
	case PlatformStatusReady, PlatformStatusReconciling, PlatformStatusFailed:
		return true
	}
	return false
}

// PlatformResource is one per-tenant platform object tracked by the control
// plane (M7). Desired state is written by provisioning; status is reported
// by the platform reconciler.
type PlatformResource struct {
	ID         string                 `json:"id"`
	OrgID      string                 `json:"orgId"`
	Kind       PlatformResourceKind   `json:"kind"`
	Name       string                 `json:"name"`
	Desired    json.RawMessage        `json:"desired"`
	Status     PlatformResourceStatus `json:"status"`
	Detail     string                 `json:"detail"`
	ReportedAt *time.Time             `json:"reportedAt,omitempty"`
	CreatedAt  time.Time              `json:"createdAt"`
	UpdatedAt  time.Time              `json:"updatedAt"`
}

// TenantGitAuthResolvedPayload is the outbox payload for
// EventTenantGitAuthResolved — emitted when the git provider resolver
// resolves/refreshes/fails a tenant's git credentials (never on cache hit).
type TenantGitAuthResolvedPayload struct {
	OrgID          string `json:"orgId"`
	AuthModel      string `json:"authModel"` // platform|byo|user
	AppID          int64  `json:"appId,omitempty"`
	InstallationID int64  `json:"installationId,omitempty"`
	APIBase        string `json:"apiBase,omitempty"`
	Result         string `json:"result"` // resolved|scope_warning|not_installed|not_connected|invalid_credentials|error
	// Model C (per-user OAuth) identifiers; never token material.
	UserSub      string `json:"userSub,omitempty"`
	ConnectionID string `json:"connectionId,omitempty"`
}

// PlatformResourcePayload is the outbox payload for platform resource events.
type PlatformResourcePayload struct {
	OrgID      string                 `json:"orgId"`
	ResourceID string                 `json:"resourceId"`
	Kind       PlatformResourceKind   `json:"kind"`
	Name       string                 `json:"name"`
	Status     PlatformResourceStatus `json:"status,omitempty"`
}

// PlatformResourceReconcilePayload is the outbox payload for an
// ops-triggered platform resource reconcile (M7.W4).
type PlatformResourceReconcilePayload struct {
	OrgID                string `json:"orgId"`
	Actor                string `json:"actor"`
	ResourcesReRequested int    `json:"resourcesReRequested"`
	ClustersNotified     int    `json:"clustersNotified"`
}

// ResourceTargetGrant is an exact target/team relation snapshot for authz
// reconciliation and lifecycle cleanup.
type ResourceTargetGrant struct {
	TargetID string `json:"targetId"`
	TeamID   string `json:"teamId"`
	Relation string `json:"relation"`
}

// ResourceTargetPayload drives current-state target authz reconciliation.
type ResourceTargetPayload struct {
	OrgID    string                `json:"orgId"`
	TargetID string                `json:"targetId"`
	Deleted  bool                  `json:"deleted,omitempty"`
	Grants   []ResourceTargetGrant `json:"grants,omitempty"`
}

// TeamSeed is one default team to create with a tenant and the permission
// bundle its role grants (snapshot at event time, so tuple consumers never
// need DB reads).
type TeamSeed struct {
	TeamID      string   `json:"teamId"`
	Name        string   `json:"name"`
	Permissions []string `json:"permissions"`
}

// TenantCreatedPayload is the outbox payload for EventTenantCreated.
type TenantCreatedPayload struct {
	OrgID string     `json:"orgId"`
	Slug  string     `json:"slug"`
	Teams []TeamSeed `json:"teams"`
}

// TenantDeletingPayload is the outbox payload for EventTenantDeleting. It
// carries the full snapshot of OpenFGA tuples to retract (org role tuples
// per team, team member tuples, and org parent tuples per child object) so
// consumers never need FGA Reads. Objects maps an FGA object type
// (cluster, cloud_account, cluster_set, policy_pack, extension, rollout,
// drift_event, tenant_zone) to the org's object ids of that type.
type TenantDeletingPayload struct {
	OrgID        string                `json:"orgId"`
	Slug         string                `json:"slug"`
	Teams        []TeamSeed            `json:"teams"`
	Members      []MembershipPayload   `json:"members"`
	Objects      map[string][]string   `json:"objects"`
	TargetGrants []ResourceTargetGrant `json:"targetGrants,omitempty"`
}

// TenantDeletedPayload is the outbox payload for EventTenantDeleted.
type TenantDeletedPayload struct {
	OrgID string `json:"orgId"`
	Slug  string `json:"slug"`
}

// Tenant deletion state machine states (tenant_deletions.state).
const (
	// TenantDeletionStateAwaitingApproval is the request-time state: the
	// teardown must not run until the lifecycle approval is granted (the
	// resume scan never touches rows in this state).
	TenantDeletionStateAwaitingApproval = "awaiting_approval"
	TenantDeletionStateDeleting         = "deleting"
	TenantDeletionStateFailed           = "delete_failed"
)

// TenantDeletion is one tenant teardown in flight (ADR-0006). Step is the
// last completed teardown step; the runner resumes after it. Snapshot is the
// stored TenantDeletingPayload used for the synchronous FGA cleanup step.
type TenantDeletion struct {
	OrgID       string          `json:"orgId"`
	State       string          `json:"state"`
	Step        string          `json:"step"`
	Force       bool            `json:"force"`
	Reason      string          `json:"reason,omitempty"`
	RequestedBy string          `json:"requestedBy"`
	ApprovalID  string          `json:"approvalId,omitempty"`
	LastError   string          `json:"lastError,omitempty"`
	Snapshot    json.RawMessage `json:"-"`
	CreatedAt   time.Time       `json:"createdAt"`
	UpdatedAt   time.Time       `json:"updatedAt"`
}

// TeamCreatedPayload is the outbox payload for EventTeamCreated and
// EventTeamDeleted; Permissions is the team's role bundle snapshot driving
// the per-permission org tuple write/retraction.
type TeamCreatedPayload struct {
	OrgID        string                `json:"orgId"`
	TeamID       string                `json:"teamId"`
	Name         string                `json:"name"`
	RoleID       string                `json:"roleId"`
	RoleName     string                `json:"roleName"`
	Permissions  []string              `json:"permissions"`
	TargetGrants []ResourceTargetGrant `json:"targetGrants,omitempty"`
}

// MembershipPayload is the outbox payload for membership add/remove events.
type MembershipPayload struct {
	OrgID  string `json:"orgId"`
	TeamID string `json:"teamId"`
	UserID string `json:"userId"`
	RoleID string `json:"roleId"`
}

// Identity client types (Settings design §3.1). The client secret lives only
// in Keycloak — it is returned exactly once at create/rotate and never
// persisted server-side; the DB projection carries metadata only.
const (
	IdentityClientTypeService = "service"
	IdentityClientTypePublic  = "public"

	IdentityClientStatusActive   = "active"
	IdentityClientStatusDisabled = "disabled"
)

// IdentityClient is the server-side metadata projection of a tenant-scoped
// Keycloak OIDC client (clientId org-<org>-<name>).
type IdentityClient struct {
	ClientID     string    `json:"clientId"`
	OrgID        string    `json:"-"`
	Name         string    `json:"name"`
	Type         string    `json:"type"`
	Audiences    []string  `json:"audiences"`
	Scopes       []string  `json:"scopes"`
	RedirectURIs []string  `json:"redirectUris,omitempty"`
	Status       string    `json:"status"`
	CreatedAt    time.Time `json:"createdAt"`
}

// TeamRoleMapping is one team → org role assignment in the declarative RBAC
// mapping set.
type TeamRoleMapping struct {
	Team   string `json:"team"`
	RoleID string `json:"roleId"`
}

// TeamRoleChange records one role transition applied by a mappings update.
// The permission snapshots let the tuple writer retract old-permission and
// write new-permission tuples without DB reads.
type TeamRoleChange struct {
	TeamID         string   `json:"teamId"`
	Name           string   `json:"name"`
	OldRoleID      string   `json:"oldRoleId"`
	OldPermissions []string `json:"oldPermissions"`
	NewRoleID      string   `json:"newRoleId"`
	NewPermissions []string `json:"newPermissions"`
}

// RBACMappingsPayload is the outbox payload for EventRBACMappingsUpdated;
// the tuple writer retracts old-role and writes new-role team tuples.
type RBACMappingsPayload struct {
	OrgID   string           `json:"orgId"`
	Changes []TeamRoleChange `json:"changes"`
}

// RolePayload is the outbox payload for role.created/updated/deleted. For
// role.updated, TeamIDs lists the teams bound to the role so the tuple
// writer can rewrite their org tuples from the old/new permission snapshots
// without DB reads. Created roles have no bound teams; deletion of a role
// with bound teams is rejected, so TeamIDs is defensive there.
type RolePayload struct {
	OrgID          string   `json:"orgId"`
	RoleID         string   `json:"roleId"`
	Name           string   `json:"name"`
	OldPermissions []string `json:"oldPermissions,omitempty"`
	NewPermissions []string `json:"newPermissions,omitempty"`
	TeamIDs        []string `json:"teamIds,omitempty"`
}

// IdP brokering types (Settings design §3.3, OIDC-only v1). The IdP client
// secret lives only in Keycloak — it is write-only (masked on read) and
// never persisted or returned server-side; the DB projection carries
// metadata only.
const (
	EventIdPBrokerCreated = "idp.broker.created"
	EventIdPBrokerUpdated = "idp.broker.updated"
	EventIdPBrokerDeleted = "idp.broker.deleted"
)

// IdPClaimMapping names the brokered tokens' claims used for identity
// attributes (email) and group attribution (groups).
type IdPClaimMapping struct {
	Email  string `json:"email,omitempty"`
	Groups string `json:"groups,omitempty"`
}

// BrokeredIdP is the server-side metadata projection of a tenant's brokered
// OIDC identity provider (KC alias org-<org>-<alias>); one per org in v1.
type BrokeredIdP struct {
	Alias        string          `json:"alias"`
	OrgID        string          `json:"-"`
	IssuerURL    string          `json:"issuerUrl"`
	ClientID     string          `json:"clientId"`
	ClaimMapping IdPClaimMapping `json:"claimMapping"`
	DomainHints  []string        `json:"domainHints"`
	CreatedAt    time.Time       `json:"createdAt"`
}

// IdPBrokerPayload is the outbox payload for the idp.broker.* events.
type IdPBrokerPayload struct {
	OrgID string `json:"orgId"`
	Alias string `json:"alias"`
}

// Cloud account states (plan §5.7).
const (
	CloudAccountStatePendingValidation = "pending_validation"
	CloudAccountStateActive            = "active"
	CloudAccountStateInvalid           = "invalid"
	CloudAccountStateRevoked           = "revoked"
)

// Cloud account run contexts (§5.7): where Crossplane materializes the
// per-account ProviderConfig.
const (
	CloudAccountRunContextTenant   = "tenant"
	CloudAccountRunContextPlatform = "platform"
)

// CloudAccount is a registered cloud account (AWS first, plan §5.7). It
// stores ONLY account ID, role ARN, external ID and issuer metadata — never
// keys. Revocation is tenant-side: the tenant deletes the IAM role.
//
// This entity is a public contract: the Tenant Zone Factory (M3-W2) builds
// on it (management-scope accounts, trust bootstrap). Keep the API stable.
type CloudAccount struct {
	ID            string     `json:"id"`
	OrgID         string     `json:"orgId"`
	Provider      string     `json:"provider"` // "aws"
	AccountID     string     `json:"accountId"`
	RoleARN       string     `json:"roleArn"`
	ExternalID    string     `json:"externalId,omitempty"`
	IssuerURL     string     `json:"issuerUrl,omitempty"`
	RunContext    string     `json:"runContext"` // tenant | platform
	State         string     `json:"state"`
	ValidatedAt   *time.Time `json:"validatedAt,omitempty"`
	ValidationErr string     `json:"validationError,omitempty"`
	CreatedBy     string     `json:"createdBy,omitempty"`
	CreatedAt     time.Time  `json:"createdAt"`
}

// CloudAccountPayload is the outbox payload for cloud account events.
type CloudAccountPayload struct {
	OrgID     string `json:"orgId"`
	AccountID string `json:"accountId"` // cloud_accounts.id
	AWSAcct   string `json:"awsAccountId,omitempty"`
	State     string `json:"state,omitempty"`
}

// UserGitPayload is the outbox payload for user git connection events
// (W4). Never carries token material.
type UserGitPayload struct {
	OrgID        string `json:"orgId"`
	UserSub      string `json:"userSub"`
	Provider     string `json:"provider"`
	ConnectionID string `json:"connectionId"`
}

// Policy targets / engines (plan §5.11).
const (
	PolicyTargetRequest = "request"
	PolicyTargetRender  = "render"
	PolicyEngineRego    = "rego"
)

// Policy is one versioned policy document evaluated at request-time
// (pre-flight) or render-time (manifest checks).
type Policy struct {
	ID        string    `json:"id"`
	OrgID     string    `json:"orgId,omitempty"` // empty = platform-global
	Name      string    `json:"name"`
	Target    string    `json:"target"`
	Engine    string    `json:"engine"`
	Source    string    `json:"source"`
	Enabled   bool      `json:"enabled"`
	Version   int       `json:"version"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// PolicyViolation is one failed rule with reason + remediation (§5.11:
// developers see why and what to change, not just a denial).
type PolicyViolation struct {
	Rule        string `json:"rule"`
	Reason      string `json:"reason"`
	Remediation string `json:"remediation"`
	Exempted    bool   `json:"exempted,omitempty"`
}

// PolicyDecision is the outcome of a policy evaluation.
type PolicyDecision struct {
	Allow      bool              `json:"allow"`
	Warnings   []PolicyViolation `json:"warnings,omitempty"`
	Violations []PolicyViolation `json:"violations,omitempty"`
}

// ClusterSet is a label-selector grouping of clusters — the targeting unit
// for fleet-wide operations (§5.11).
type ClusterSet struct {
	ID            string            `json:"id"`
	OrgID         string            `json:"orgId"`
	Name          string            `json:"name"`
	LabelSelector map[string]string `json:"labelSelector"`
	CreatedAt     time.Time         `json:"createdAt"`
}

// Policy pack engines (§5.11).
const (
	PolicyPackEngineKyverno = "kyverno"
	PolicyPackEngineCELVAP  = "cel-vap"
)

// PolicyPack is a versioned bundle of in-cluster admission policies
// (Kyverno or CEL ValidatingAdmissionPolicies) distributed to ClusterSets.
type PolicyPack struct {
	ID         string          `json:"id"`
	OrgID      string          `json:"orgId,omitempty"` // empty = platform-global
	Name       string          `json:"name"`
	Engine     string          `json:"engine"`
	OCIRef     string          `json:"ociRef,omitempty"`
	Version    string          `json:"version"`
	Parameters json.RawMessage `json:"parameters,omitempty"`
	Manifests  json.RawMessage `json:"manifests"` // array of YAML/JSON documents
	CreatedAt  time.Time       `json:"createdAt"`
}

// Policy assignment targets.
const (
	PolicyTargetClusterSet = "clusterset"
	PolicyTargetTenant     = "tenant"
	PolicyTargetCluster    = "cluster"
)

// PolicyAssignment binds a pack to a ClusterSet / tenant / cluster.
type PolicyAssignment struct {
	ID         string    `json:"id"`
	PackID     string    `json:"packId"`
	TargetType string    `json:"targetType"`
	TargetID   string    `json:"targetId"`
	State      string    `json:"state"`
	CreatedAt  time.Time `json:"createdAt"`
}

// PolicyPackAssignedPayload is the outbox payload for pack assignment.
type PolicyPackAssignedPayload struct {
	OrgID        string `json:"orgId"`
	PackID       string `json:"packId"`
	AssignmentID string `json:"assignmentId"`
	TargetType   string `json:"targetType"`
	TargetID     string `json:"targetId"`
}

// ClusterSetPayload is the outbox payload for cluster set lifecycle events.
type ClusterSetPayload struct {
	OrgID        string `json:"orgId"`
	ClusterSetID string `json:"clusterSetId"`
}

// Exemption states.
const (
	ExemptionStatePending  = "pending"
	ExemptionStateApproved = "approved"
	ExemptionStateRejected = "rejected"
	ExemptionStateExpired  = "expired"
)

// Exemption is a time-boxed, approval-gated policy waiver (§5.11).
type Exemption struct {
	ID         string          `json:"id"`
	OrgID      string          `json:"orgId"`
	PolicyID   string          `json:"policyId"`
	Scope      json.RawMessage `json:"scope"`
	Reason     string          `json:"reason"`
	State      string          `json:"state"`
	ExpiresAt  time.Time       `json:"expiresAt"`
	ApprovedBy string          `json:"approvedBy,omitempty"`
	CreatedBy  string          `json:"createdBy,omitempty"`
	CreatedAt  time.Time       `json:"createdAt"`
}

// ExemptionPayload is the outbox payload for exemption events.
type ExemptionPayload struct {
	OrgID       string `json:"orgId"`
	ExemptionID string `json:"exemptionId"`
	PolicyID    string `json:"policyId"`
	State       string `json:"state"`
}

// Notification endpoint kinds (§5.2 v1: Slack + generic webhook).
const (
	NotificationKindSlack   = "slack"
	NotificationKindWebhook = "webhook"
)

// NotificationEndpoint is a tenant-configured delivery target. The Secret
// holds an HMAC signing key for webhook kind (never returned by the API).
type NotificationEndpoint struct {
	ID        string    `json:"id"`
	OrgID     string    `json:"orgId"`
	Name      string    `json:"name"`
	Kind      string    `json:"kind"`
	URL       string    `json:"url"`
	Secret    string    `json:"-"`
	Events    []string  `json:"events"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"createdAt"`
}

// NotificationEndpointPayload identifies lifecycle changes for org-fenced projection.
// It deliberately excludes endpoint URLs, secrets, and delivery configuration.
type NotificationEndpointPayload struct {
	OrgID      string `json:"orgId"`
	EndpointID string `json:"endpointId"`
	Name       string `json:"name"`
}

// Extension states (plan §5.8/§5.9): lifecycle of a registered backend
// plugin sidecar.
const (
	ExtensionStatePending  = "pending"
	ExtensionStateReady    = "ready"
	ExtensionStateDegraded = "degraded"
	ExtensionStateStopped  = "stopped"
)

// Extension kinds (§5.8). A single extension row may pair a backend plugin
// with a UI remote (spec.kinds: [backend, ui]); kind records the backend
// presence and the nullable Extension.Ui descriptor records the UI presence.
const (
	ExtensionKindBackend = "backend"
	ExtensionKindUI      = "ui"
)

// UI extension slot kinds (§8.4): the typed extension-point blueprints a
// Module Federation remote may register against. Kept in sync with
// inari-ui-plugin-sdk SlotKind.
const (
	UiSlotNavItem        = "nav-item"
	UiSlotCatalogCard    = "catalog-card"
	UiSlotClusterTab     = "cluster-tab"
	UiSlotInstanceAction = "instance-action"
	UiSlotFormWidget     = "form-widget"
	UiSlotPage           = "page"
)

// UiSlotDescriptor names one slot contribution of a UI extension.
type UiSlotDescriptor struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// UiExtensionDescriptor is the UI half of an extension (plan §5.8): the
// Module Federation remote source plus its declared slots. Exactly one of
// RemoteEntry (external HTTPS URL) or RemoteEntryOci (oras artifact ref
// carrying a remoteEntry.js layer) is set; the control plane serves the
// asset itself and reports its own URL to the console. Checksum optionally
// pins the sha256 (hex) of the fetched remoteEntry.js. RequiredPermission is
// the extension RBAC verb the console requires before rendering the remote's
// slots; empty defaults to `extensions:invoke:<name>` (fail closed,
// mirroring the backend proxy's unconditional invoke check). The
// remoteEntry.js asset itself is served without authentication — it is
// public client-side JavaScript, integrity-pinned hub-side.
type UiExtensionDescriptor struct {
	RemoteEntry        string             `json:"remoteEntry,omitempty"`
	RemoteEntryOci     string             `json:"remoteEntryOci,omitempty"`
	Checksum           string             `json:"checksum,omitempty"`
	Title              string             `json:"title,omitempty"`
	Description        string             `json:"description,omitempty"`
	RequiredPermission string             `json:"requiredPermission,omitempty"`
	Slots              []UiSlotDescriptor `json:"slots"`
	Enabled            bool               `json:"enabled"`
}

// Extension is a registered backend plugin (plan §5.9). The manifest is the
// plugin-declared descriptor (capabilities, contributed routes); Endpoint is
// the sidecar HTTP base URL the authenticated reverse proxy targets. Checksum
// is the sha256 of the plugin binary/artifact verified at handshake.
type Extension struct {
	ID             string                 `json:"id"`
	OrgID          string                 `json:"orgId,omitempty"` // empty = platform-global
	Name           string                 `json:"name"`
	Version        string                 `json:"version"`
	Kind           string                 `json:"kind"`
	Manifest       json.RawMessage        `json:"manifest,omitempty"`
	Contracts      *extensionv1.Contracts `json:"contracts,omitempty"`
	Ui             *UiExtensionDescriptor `json:"ui,omitempty"`
	Endpoint       string                 `json:"endpoint"`
	Checksum       string                 `json:"checksum"`
	State          string                 `json:"state"`
	DegradedReason string                 `json:"degradedReason,omitempty"`
	DegradedDetail string                 `json:"degradedDetail,omitempty"`
	// ClientID is the dedicated Keycloak service-account client (ext-<name>)
	// gating the extension-gateway tunnel (ADR-0008). The secret is never
	// persisted — returned once at provision/rotate.
	ClientID  string    `json:"clientId,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// ExtensionCredentials is the one-time secret material for an extension's
// Keycloak client, returned only by register/rotate responses.
type ExtensionCredentials struct {
	ClientID string `json:"clientId"`
	Secret   string `json:"secret"`
}

// ExtensionPayload is the outbox payload for extension lifecycle events.
type ExtensionPayload struct {
	OrgID       string `json:"orgId"`
	ExtensionID string `json:"extensionId"`
	Name        string `json:"name"`
	State       string `json:"state,omitempty"`
}

// Rollout kinds (plan §5.11): what a staged fleet rollout pushes.
const (
	RolloutKindCapability     = "capability"
	RolloutKindPolicyPack     = "policy_pack"
	RolloutKindAgentUpgrade   = "agent_upgrade"
	RolloutKindCatalogVersion = "catalog_version"
)

// Rollout states.
const (
	RolloutStatePending     = "pending"
	RolloutStateRunning     = "running"
	RolloutStateWaitingGate = "waiting_gate"
	RolloutStatePaused      = "paused"
	RolloutStateFailed      = "failed"
	RolloutStateCompleted   = "completed"
	RolloutStateRolledBack  = "rolled_back"
)

// RolloutStageGate pauses progression between stages: either a timed wait
// (WaitSeconds) or an approval gate via the Approvals module (§5.11).
type RolloutStageGate struct {
	Type        string `json:"type"` // "wait" | "approval"
	WaitSeconds int    `json:"waitSeconds,omitempty"`
}

// RolloutStage selects ClusterSets and bounds fan-out concurrency.
// MaxConcurrency is a count (e.g. "3") or a percentage of stage members
// (e.g. "25%").
type RolloutStage struct {
	Name           string            `json:"name"`
	ClusterSetIDs  []string          `json:"clusterSetIds"`
	MaxConcurrency string            `json:"maxConcurrency"`
	BeforeGate     *RolloutStageGate `json:"beforeGate,omitempty"`
	AfterGate      *RolloutStageGate `json:"afterGate,omitempty"`
}

// RolloutGateContext records a pending before/after-stage gate while the
// rollout sits in waiting_gate. For wait gates, EnteredAt + WaitSeconds
// decide resumption; for approval gates, ApprovalID links the Approvals
// request whose decision resumes the rollout.
type RolloutGateContext struct {
	Gate        string    `json:"gate"` // "before" | "after"
	Type        string    `json:"type"` // "wait" | "approval"
	WaitSeconds int       `json:"waitSeconds,omitempty"`
	ApprovalID  string    `json:"approvalId,omitempty"`
	EnteredAt   time.Time `json:"enteredAt"`
}

// Rollout is a staged, gated fleet operation (plan §5.9/§5.11). Desired
// state is handed to agents via the command queue — execution stays
// credential-free on the hub.
type Rollout struct {
	ID             string              `json:"id"`
	OrgID          string              `json:"orgId"`
	Name           string              `json:"name"`
	Kind           string              `json:"kind"`
	TargetRef      string              `json:"targetRef"` // pack ID / catalog item ID / capability name
	DesiredVersion string              `json:"desiredVersion"`
	Stages         []RolloutStage      `json:"stages"`
	State          string              `json:"state"`
	CurrentStage   int                 `json:"currentStage"`
	GateContext    *RolloutGateContext `json:"gateContext,omitempty"`
	CreatedBy      string              `json:"createdBy"`
	CreatedAt      time.Time           `json:"createdAt"`
	UpdatedAt      time.Time           `json:"updatedAt"`
}

// Rollout target statuses.
const (
	RolloutTargetPending   = "pending"
	RolloutTargetDelivered = "delivered"
	RolloutTargetHealthy   = "healthy"
	RolloutTargetFailed    = "failed"
)

// RolloutTarget tracks one cluster's progress through a rollout stage.
type RolloutTarget struct {
	RolloutID      string    `json:"rolloutId"`
	ClusterID      string    `json:"clusterId"`
	Stage          int       `json:"stage"`
	Status         string    `json:"status"`
	CommandID      string    `json:"commandId,omitempty"`
	ObservedHealth string    `json:"observedHealth,omitempty"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

// RolloutPayload is the outbox payload for rollout lifecycle events.
type RolloutPayload struct {
	OrgID     string `json:"orgId"`
	RolloutID string `json:"rolloutId"`
	State     string `json:"state,omitempty"`
	Stage     int    `json:"stage,omitempty"`
}

// Agent channels (plan §5.11): desired agent version tracks.
const (
	AgentChannelStable = "stable"
	AgentChannelCanary = "canary"
)

// AgentChannel pins a desired agent version to a ClusterSet channel.
type AgentChannel struct {
	ID                  string    `json:"id"`
	OrgID               string    `json:"orgId"`
	ClusterSetID        string    `json:"clusterSetId"`
	Channel             string    `json:"channel"`
	DesiredAgentVersion string    `json:"desiredAgentVersion"`
	CreatedAt           time.Time `json:"createdAt"`
	UpdatedAt           time.Time `json:"updatedAt"`
}

// Drift event kinds (plan §5.11): what diverged.
const (
	DriftKindInstanceSpec = "instance_spec"
	DriftKindCapability   = "capability"
	DriftKindAgentVersion = "agent_version"
)

// DriftEvent records one detected desired-vs-reported divergence (§5.9).
// v1 is report-only: detection never triggers remediation.
type DriftEvent struct {
	ID           string    `json:"id"`
	OrgID        string    `json:"orgId"`
	ClusterID    string    `json:"clusterId"`
	Kind         string    `json:"kind"`
	ResourceRef  string    `json:"resourceRef,omitempty"`
	DesiredHash  string    `json:"desiredHash,omitempty"`
	ReportedHash string    `json:"reportedHash,omitempty"`
	Detail       string    `json:"detail,omitempty"`
	Status       string    `json:"status"` // "open" | "resolved"
	DetectedAt   time.Time `json:"detectedAt"`
}

// DriftPayload is the outbox payload for EventDriftDetected.
type DriftPayload struct {
	OrgID       string `json:"orgId"`
	DriftID     string `json:"driftId"`
	ClusterID   string `json:"clusterId"`
	Kind        string `json:"kind"`
	ResourceRef string `json:"resourceRef,omitempty"`
}

// Notification delivery states.
const (
	DeliveryStatusPending   = "pending"
	DeliveryStatusDelivered = "delivered"
	DeliveryStatusFailed    = "failed"
)

// NotificationDelivery records one attempted delivery for retry/audit.
type NotificationDelivery struct {
	ID            string          `json:"id"`
	EndpointID    string          `json:"endpointId"`
	EventType     string          `json:"eventType"`
	Payload       json.RawMessage `json:"payload"`
	Status        string          `json:"status"`
	Attempts      int             `json:"attempts"`
	LastError     string          `json:"lastError,omitempty"`
	CreatedAt     time.Time       `json:"createdAt"`
	DeliveredAt   *time.Time      `json:"deliveredAt,omitempty"`
	OutboxEventID *int64          `json:"-"`
}

// Tenant Zone lifecycle (plan §5.12): the resumable, idempotent vending
// state machine. Long-running AWS operations are tracked as step
// sub-resources with status; failures route to manual_intervention (§10).
type TenantZoneState string

const (
	ZoneStateRequested                   TenantZoneState = "requested"
	ZoneStatePendingApproval             TenantZoneState = "pending_approval"
	ZoneStateProvisioning                TenantZoneState = "provisioning"
	ZoneStateWiring                      TenantZoneState = "wiring"
	ZoneStateActive                      TenantZoneState = "active"
	ZoneStateFailed                      TenantZoneState = "failed"
	ZoneStateManualIntervention          TenantZoneState = "manual_intervention"
	ZoneStateDecommissionPendingApproval TenantZoneState = "decommission_pending_approval"
	ZoneStateCordoning                   TenantZoneState = "cordoning"
	ZoneStateDraining                    TenantZoneState = "draining"
	ZoneStateDecommissioning             TenantZoneState = "decommissioning"
	ZoneStateClosed                      TenantZoneState = "closed"
)

// Provisioning step names (in order) and their decommission mirrors.
const (
	ZoneStepPreflight      = "preflight"
	ZoneStepAccountVend    = "account_vend"
	ZoneStepTrustBootstrap = "trust_bootstrap"
	ZoneStepEKSProvision   = "eks_provision"
	ZoneStepInariWiring    = "inari_wiring"

	ZoneStepCordon = "cordon"
	ZoneStepDrain  = "drain"
	// ZoneStepPlatformManifestsDelete removes the tenant's platform CR
	// manifests from the platform GitOps repo (M7.W4 teardown).
	ZoneStepPlatformManifestsDelete = "platform_manifests_delete"
	ZoneStepEKSDelete               = "eks_delete"
	ZoneStepAccountClose            = "account_close"
	ZoneStepIdentityRevoke          = "identity_revoke"
	ZoneStepAuditArchive            = "audit_archive"
)

// TenantZone step statuses.
const (
	ZoneStepPending   = "pending"
	ZoneStepRunning   = "running"
	ZoneStepWaiting   = "waiting" // async AWS/MR operation in flight
	ZoneStepSucceeded = "succeeded"
	ZoneStepFailed    = "failed"
	ZoneStepSkipped   = "skipped"
)

// TenantZone is one vended (or in-progress) tenant zone (plan §5.9, §5.12).
type TenantZone struct {
	ID                  string            `json:"id"`
	Slug                string            `json:"slug"`
	DisplayName         string            `json:"displayName"`
	OwnerOrgID          string            `json:"ownerOrgId"`      // org owning the management account (platform org)
	OrgID               string            `json:"orgId,omitempty"` // wired Keycloak org; empty until inari_wiring
	OUID                string            `json:"ouId"`
	Region              string            `json:"region"`
	Tier                string            `json:"tier"`
	State               TenantZoneState   `json:"state"`
	ManagementAccountID string            `json:"managementAccountId"` // cloud_accounts.id (scope: management)
	AWSAccountID        string            `json:"awsAccountId,omitempty"`
	ClusterID           string            `json:"clusterId,omitempty"`
	CloudAccountID      string            `json:"cloudAccountId,omitempty"`
	KeycloakOrgID       string            `json:"keycloakOrgId,omitempty"`
	GitRepo             string            `json:"gitRepo,omitempty"`
	Tags                map[string]string `json:"tags,omitempty"` // mandatory cost/allocation tags (§5.12)
	Error               string            `json:"error,omitempty"`
	CreatedBy           string            `json:"createdBy"`
	CreatedAt           time.Time         `json:"createdAt"`
	UpdatedAt           time.Time         `json:"updatedAt"`
}

// TenantZoneStep tracks one sub-resource of the vending/decommission flow
// (plan §5.12 "long-running AWS operations tracked as sub-resources with
// status"). ExternalRef persists the async operation handle (CreateAccount
// request ID, MR ref) so restarts resume polling instead of re-creating.
type TenantZoneStep struct {
	ZoneID      string          `json:"zoneId"`
	Step        string          `json:"step"`
	Status      string          `json:"status"`
	ExternalRef string          `json:"externalRef,omitempty"`
	Detail      json.RawMessage `json:"detail,omitempty"`
	Attempts    int             `json:"attempts"`
	UpdatedAt   time.Time       `json:"updatedAt"`
}

// Tenant zone outbox events.
const (
	EventTenantZoneRequested             = "tenant_zone.requested"
	EventTenantZoneProvisioning          = "tenant_zone.provisioning"
	EventTenantZoneStepUpdated           = "tenant_zone.step_updated"
	EventTenantZoneActive                = "tenant_zone.active"
	EventTenantZoneFailed                = "tenant_zone.failed"
	EventTenantZoneDecommissionRequested = "tenant_zone.decommission_requested"
	EventTenantZoneDecommissionDenied    = "tenant_zone.decommission_denied"
	EventTenantZoneClosed                = "tenant_zone.closed"
)

// Secret store scopes (Settings design §3.2): platform stores are managed by
// the platform team and read-only for tenants; cluster stores are tenant-owned.
const (
	SecretStoreScopePlatform = "platform"
	SecretStoreScopeCluster  = "cluster"
)

// Secret store agent commands are typed contract events
// (agentv1.EVENT_TYPE_SECRET_STORE_APPLY/DELETE); payloads are protojson Any
// of agentv1.SecretStoreApply/SecretStoreDelete.

// SecretRef references a cluster-side Kubernetes Secret holding the
// provider credentials. The control plane only ever stores this reference —
// credential values never transit or persist on the hub (plan §4.1/§5.10).
type SecretRef struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
}

// Provider configs. Exactly one field is set on a SecretStoreProvider.
type AWSSMProvider struct {
	Region        string    `json:"region"`
	AuthSecretRef SecretRef `json:"authSecretRef"`
}

type VaultProvider struct {
	Server        string    `json:"server"`
	Path          string    `json:"path,omitempty"`
	AuthSecretRef SecretRef `json:"authSecretRef"`
}

type GCPSMProvider struct {
	ProjectID     string    `json:"projectId"`
	AuthSecretRef SecretRef `json:"authSecretRef"`
}

type AzureKVProvider struct {
	VaultURL      string    `json:"vaultUrl"`
	TenantID      string    `json:"tenantId,omitempty"`
	AuthSecretRef SecretRef `json:"authSecretRef"`
}

// SecretStoreProvider selects exactly one ESO backend. All credential
// material stays cluster-side via AuthSecretRef.
type SecretStoreProvider struct {
	AWSSM   *AWSSMProvider   `json:"awsSM,omitempty"`
	Vault   *VaultProvider   `json:"vault,omitempty"`
	GCPSM   *GCPSMProvider   `json:"gcpsm,omitempty"`
	AzureKV *AzureKVProvider `json:"azurekv,omitempty"`
}

// SecretStoreTargets selects the clusters a store is delivered to: exactly
// one of ClusterSetRef or ClusterIDs.
type SecretStoreTargets struct {
	ClusterSetRef string   `json:"clusterSetRef,omitempty"`
	ClusterIDs    []string `json:"clusterIds,omitempty"`
}

// SecretStore is one registered ESO SecretStore (Settings design §3.2). The
// store name is the registry lookup key used by secret delivery (replacing
// the hardcoded "inari-platform").
type SecretStore struct {
	ID        string              `json:"id"`
	OrgID     string              `json:"orgId"`
	Name      string              `json:"name"`
	Scope     string              `json:"scope"`
	Targets   SecretStoreTargets  `json:"targets"`
	Provider  SecretStoreProvider `json:"provider"`
	CreatedAt time.Time           `json:"createdAt"`
	UpdatedAt time.Time           `json:"updatedAt"`
}

// SecretStoreCondition is one agent-reported delivery condition per cluster.
type SecretStoreCondition struct {
	ClusterID string `json:"clusterId"`
	Type      string `json:"type"`   // e.g. "Ready"
	Status    string `json:"status"` // "True" | "False"
	Reason    string `json:"reason"` // "Delivered" | "Pending" | "Failed"
	Message   string `json:"message,omitempty"`
}

// SecretStoreStatus is the delivery projection for one store (Settings
// design §3.2): delivered is true once every target cluster acked.
type SecretStoreStatus struct {
	Delivered  bool                   `json:"delivered"`
	Conditions []SecretStoreCondition `json:"conditions,omitempty"`
}

// SecretStorePayload is the outbox payload for secretstore lifecycle events.
type SecretStorePayload struct {
	OrgID   string `json:"orgId"`
	StoreID string `json:"storeId"`
	Name    string `json:"name"`
	Scope   string `json:"scope"`
}

// TenantZonePayload is the outbox payload for tenant zone events. ZoneOrgID
// is the zone's own (wired) organization, set once known; OrgID is the
// owning platform org the event is scoped to.
type TenantZonePayload struct {
	OrgID      string `json:"orgId,omitempty"`
	ZoneOrgID  string `json:"zoneOrgId,omitempty"`
	ZoneID     string `json:"zoneId"`
	Slug       string `json:"slug"`
	State      string `json:"state,omitempty"`
	Step       string `json:"step,omitempty"`
	StepStatus string `json:"stepStatus,omitempty"`
}

// ScaffoldGitFallbackPayload is the outbox payload for
// EventScaffoldGitFallback: a user-scoped template run whose initiating
// user had no git connection fell back to the platform app per the
// tenant's userTemplateFallback=platform_app policy (M8.W6). Identifiers
// only — never credential material.
type ScaffoldGitFallbackPayload struct {
	OrgID        string `json:"orgId"`
	RunID        string `json:"runId"`
	TemplateName string `json:"templateName,omitempty"`
	UserSub      string `json:"userSub"`
	// Reason classifies the failed user resolution: no_connection |
	// user_model_unsupported.
	Reason string `json:"reason"`
	// Fallback is the applied route (always "platform_app" today).
	Fallback string `json:"fallback"`
}

// ScaffoldPhase is the coarse lifecycle state of a scaffold run (M8
// scaffolding, plan §4/§10).
type ScaffoldPhase string

const (
	ScaffoldPhasePending            ScaffoldPhase = "pending"
	ScaffoldPhaseRendering          ScaffoldPhase = "rendering"
	ScaffoldPhaseCreatingRepo       ScaffoldPhase = "creating-repo"
	ScaffoldPhaseCreatingPipeline   ScaffoldPhase = "creating-pipeline"
	ScaffoldPhaseRegisteringCatalog ScaffoldPhase = "registering-catalog"
	ScaffoldPhaseBindingRBAC        ScaffoldPhase = "binding-rbac"
	ScaffoldPhaseCompleted          ScaffoldPhase = "completed"
	ScaffoldPhaseFailed             ScaffoldPhase = "failed"
	// ScaffoldPhasePendingApproval parks a run after rendering while its
	// template's approval request awaits a decision (M8.W6, plan §5.3).
	// Not in the reconcile claim allowlist — the approval.decided outbox
	// event resumes (or fails) the run.
	ScaffoldPhasePendingApproval ScaffoldPhase = "pending_approval"
)

// Scaffold run step states (mirrors the tenant-zone-step vocabulary;
// "waiting" means an async operation is in flight).
const (
	ScaffoldStepPending   = "pending"
	ScaffoldStepRunning   = "running"
	ScaffoldStepWaiting   = "waiting"
	ScaffoldStepCompleted = "completed"
	ScaffoldStepFailed    = "failed"
)

// ScaffoldRun is one execution of a software template for a tenant (M8
// scaffolding, plan §4/§10).
type ScaffoldRun struct {
	ID              string          `json:"id"`
	OrgID           string          `json:"orgId"`
	TemplateItemID  string          `json:"templateItemId"`
	TemplateVersion string          `json:"templateVersion"`
	TemplateDigest  string          `json:"templateDigest,omitempty"`
	DisplayName     string          `json:"displayName"`
	Values          json.RawMessage `json:"values,omitempty"`
	Phase           ScaffoldPhase   `json:"phase"`
	Error           string          `json:"error,omitempty"`
	Outputs         json.RawMessage `json:"outputs,omitempty"`
	IdempotencyKey  string          `json:"idempotencyKey,omitempty"`
	CreatedBy       string          `json:"createdBy"`
	CreatedAt       time.Time       `json:"createdAt"`
	UpdatedAt       time.Time       `json:"updatedAt"`
	CancelledAt     *time.Time      `json:"cancelledAt,omitempty"`
}

// ScaffoldRunStep tracks one resumable step of a scaffold run. Attempts and
// Result persist progress so restarts resume instead of re-executing (same
// pattern as TenantZoneStep).
type ScaffoldRunStep struct {
	RunID       string          `json:"runId"`
	Name        string          `json:"name"`
	State       string          `json:"state"`
	Attempts    int             `json:"attempts"`
	MaxAttempts int             `json:"maxAttempts"`
	Error       string          `json:"error,omitempty"`
	Result      json.RawMessage `json:"result,omitempty"`
	UpdatedAt   time.Time       `json:"updatedAt"`
}

// Scaffold outbox events.
const (
	EventScaffoldRunCreated     = "scaffold.run_created"
	EventScaffoldRunStepUpdated = "scaffold.step_updated"
	EventScaffoldRunCompleted   = "scaffold.completed"
	EventScaffoldRunFailed      = "scaffold.failed"
	EventScaffoldRunCancelled   = "scaffold.cancelled"
	EventScaffoldRunRetried     = "scaffold.run_retried"
	EventScaffoldRunReaped      = "scaffold.run_reaped"
	EventScaffoldGitFallback    = "scaffold.git.fallback"
)

// ScaffoldRunPayload is the outbox payload for scaffold run lifecycle
// events (created / cancelled / step-updated / completed / failed / reaped).
type ScaffoldRunPayload struct {
	OrgID        string `json:"orgId"`
	RunID        string `json:"runId"`
	TemplateName string `json:"templateName,omitempty"`
	Version      string `json:"version,omitempty"`
	Phase        string `json:"phase,omitempty"`
	Step         string `json:"step,omitempty"`
	StepStatus   string `json:"stepStatus,omitempty"`
}
