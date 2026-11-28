// Package restsurface is the single source of truth for the REST route set
// of the inari-server control plane. Both the live binary
// (cmd/inari-server) and the offline OpenAPI exporter (cmd/export-openapi)
// register their huma routes through Register so the two can never drift:
// the published OpenAPI artifact always matches the served surface.
//
// Constructors and route registration never dereference their dependencies
// (they are only touched per-request), so the exporter passes a zero Deps
// and renders the full spec without any infrastructure. A route that must
// not appear in the published spec is marked huma `Hidden: true` on its
// Operation — omitting a module from this registry is never the mechanism
// for hiding routes.
package restsurface

import (
	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/addons"
	"github.com/7K-Inari/inari-server/internal/approvals"
	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/auditapi"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/catalog"
	"github.com/7K-Inari/inari-server/internal/cloudaccounts"
	"github.com/7K-Inari/inari-server/internal/clusterregistry"
	"github.com/7K-Inari/inari-server/internal/config"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/deploymentplan"
	"github.com/7K-Inari/inari-server/internal/extensionhost"
	"github.com/7K-Inari/inari-server/internal/featureflags"
	"github.com/7K-Inari/inari-server/internal/fleetmanager"
	"github.com/7K-Inari/inari-server/internal/gitrepos"
	"github.com/7K-Inari/inari-server/internal/gitwebhook"
	"github.com/7K-Inari/inari-server/internal/inventory"
	"github.com/7K-Inari/inari-server/internal/notifications"
	"github.com/7K-Inari/inari-server/internal/orchestrator"
	"github.com/7K-Inari/inari-server/internal/platformresources"
	"github.com/7K-Inari/inari-server/internal/policyservice"
	"github.com/7K-Inari/inari-server/internal/resourcetargets"
	"github.com/7K-Inari/inari-server/internal/scaffold"
	"github.com/7K-Inari/inari-server/internal/secretstores"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/tenantzonefactory"
	"github.com/7K-Inari/inari-server/internal/usergit"
	"github.com/7K-Inari/inari-server/internal/verification"
)

// Deps carries every dependency the REST handlers need. The live binary
// fills all fields; the OpenAPI exporter passes a zero value (nil services).
// Scalar/config fields (OIDCIssuerURL, IdentityScopes, AllowedAPIBases,
// RemoteEntries) only affect request-time behavior, never the route set.
type Deps struct {
	Tenancy            *tenancy.Service
	Authz              authz.Authorizer
	Clusters           *clusterregistry.Service
	CapabilitiesLister clusterregistry.CapabilitiesLister
	Catalog            *catalog.Service
	Approvals          *approvals.Service
	Inventory          *inventory.Service
	PlatformResources  *platformresources.Service
	Orchestrator       *orchestrator.Service
	Verification       *verification.Service
	GitRepos           *gitrepos.Service
	ResourceTargets    *resourcetargets.Service
	DeploymentPlans    *deploymentplan.Service
	GitWebhook         *gitwebhook.Ingress
	Addons             *addons.Service
	CloudAccounts      *cloudaccounts.Service
	Notifications      *notifications.Service
	Policies           *policyservice.Service
	Scaffold           *scaffold.Service
	TenantZones        *tenantzonefactory.Service
	Fleet              *fleetmanager.Service
	SecretStores       *secretstores.Service
	Extensions         *extensionhost.Service
	ExtensionSessions  extensionhost.SessionStore
	UserGit            *usergit.Service
	DB                 *db.DB
	AuditStore         *audit.Store

	IdentityScopes  []config.ServiceScopes
	OIDCIssuerURL   string
	AllowedAPIBases []string
	RemoteEntries   *extensionhost.RemoteEntryFetcher

	SupportedPluginContracts   []string
	SupportedUIHostAPIs        []string
	ExtensionContractsRequired bool
	ServerVersion              string

	// PlatformAdminGroup is the Keycloak realm group backing the platform
	// admins API (config INARI_PLATFORM_ADMIN_GROUP).
	PlatformAdminGroup string
	// TenantProvisioningIdentities enables actor-free service-account creation
	// only for exact client/subject pairs; the route set is unchanged.
	TenantProvisioningIdentities map[string]string
	// AuditServiceIdentities enables generic audit append/read access only for
	// exact client/subject pairs carrying the audit scope.
	AuditServiceIdentities map[string]string

	// Platform-declared agent compatibility policy (config.Agent* fields);
	// all empty omits the agentCompat block from cluster responses.
	AgentSupportedRange     string
	AgentCurrentVersion     string
	AgentRecommendedVersion string

	// Kubectl gateway (plan §7.2): kubeproxy public base URL (empty =
	// not deployed), the kubectl_access.enabled flag evaluator, and the
	// tunnel-agent liveness reader. Nil-safe (export-openapi passes zero).
	KubeproxyPublicURL string
	AccessFlags        clusterregistry.AccessFlagEvaluator
	TunnelLiveness     clusterregistry.TunnelLiveness

	// Runtime feature flags (kill-switch v2): the write service, the read
	// resolver (effective values incl. env precedence), and the explicitly
	// set env overrides (surfaced as envPinned in responses). Nil-safe.
	FeatureFlags            *featureflags.Service
	FeatureFlagsResolver    *featureflags.Resolver
	FeatureFlagEnvOverrides map[string]bool

	// Repo-write enforcement seams for the orchestrator handler (Feature
	// A, decision 5b). Nil-safe: a zero Deps (export-openapi) leaves the
	// check disabled.
	OrchestratorTeams     orchestrator.TeamLister
	OrchestratorRepos     orchestrator.RepoGetter
	OrchestratorInstances orchestrator.InstanceGetter
}

// Register mounts every module's REST routes on the huma API. The call order
// mirrors the historical wiring in cmd/inari-server; huma registration is
// order-independent (routes key on method+path).
func Register(api huma.API, d Deps) {
	tenancy.NewHandler(d.Tenancy, d.Authz).WithScopesCatalog(d.IdentityScopes).
		WithTenantProvisioningIdentities(d.TenantProvisioningIdentities).RegisterRoutes(api)
	tenancy.NewMeHandler(d.Authz, d.Tenancy, d.Tenancy).RegisterRoutes(api)
	tenancy.NewPlatformHandler(d.Tenancy, d.Authz, d.PlatformAdminGroup).RegisterRoutes(api)
	clusterregistry.NewHandler(d.Clusters, d.Tenancy, d.Authz, d.CapabilitiesLister).
		WithAccessInfo(d.OIDCIssuerURL).
		WithAgentCompat(d.AgentSupportedRange, d.AgentCurrentVersion, d.AgentRecommendedVersion).
		WithKubectlGateway(d.KubeproxyPublicURL, d.AccessFlags, d.TunnelLiveness).RegisterRoutes(api)
	catalog.NewHandler(d.Catalog, d.Tenancy, d.Authz).RegisterRoutes(api)
	approvals.NewHandler(d.Approvals, d.Tenancy, d.Authz, d.Tenancy).RegisterRoutes(api)
	inventory.NewHandler(d.Inventory, d.Tenancy, d.Authz).RegisterRoutes(api)
	platformresources.NewHandler(d.PlatformResources, d.Tenancy, d.Authz).RegisterRoutes(api)
	orchestratorHandler := orchestrator.NewHandler(d.Orchestrator, d.Tenancy, d.Authz).
		WithAllowedAPIBases(d.AllowedAPIBases).
		WithRepoWriteEnforcement(d.OrchestratorTeams, d.OrchestratorRepos, d.OrchestratorInstances)
	orchestratorHandler.RegisterRoutes(api)
	verification.NewHandler(d.Verification, d.Tenancy, d.Authz).RegisterRoutes(api)
	gitrepos.NewHandler(d.GitRepos, d.Tenancy, d.Authz).RegisterRoutes(api)
	resourcetargets.NewHandler(d.ResourceTargets, d.Tenancy, d.Authz).RegisterRoutes(api)
	deploymentplan.NewHandler(d.DeploymentPlans, d.Tenancy, d.Authz).WithRepoWriteEnforcement(orchestratorHandler).RegisterRoutes(api)
	gitwebhook.NewHandler(d.GitWebhook).RegisterRoutes(api)
	// Addons reuse the orchestrator's repo-write enforcement seams
	// (Feature A decision 5b applies to addon writes too).
	addons.NewHandler(d.Addons, d.Tenancy, d.Authz).
		WithRepoWriteEnforcement(d.OrchestratorTeams, d.OrchestratorRepos).
		RegisterRoutes(api)
	cloudaccounts.NewHandler(d.CloudAccounts, d.Tenancy, d.Clusters, d.Authz).RegisterRoutes(api)
	notifications.NewHandler(d.Notifications, d.Tenancy, d.Authz).RegisterRoutes(api)
	policyservice.NewHandler(d.Policies, d.Tenancy, d.Authz).RegisterRoutes(api)
	scaffold.NewHandler(d.Scaffold, d.Tenancy, d.Authz).RegisterRoutes(api)
	tenantzonefactory.NewHandler(d.TenantZones, d.Tenancy, d.Authz).RegisterRoutes(api)
	fleetmanager.NewHandler(d.Fleet, d.Tenancy, d.Authz).RegisterRoutes(api)
	secretstores.NewHandler(d.SecretStores, d.Tenancy, d.Authz).RegisterRoutes(api)
	extensionhost.NewHandler(d.Extensions, d.Tenancy, d.Authz).
		WithRemoteEntryFetcher(d.RemoteEntries).
		WithSessionStore(d.ExtensionSessions).RegisterRoutes(api)
	contractPolicy, err := extensionhost.NewContractPolicy(d.SupportedPluginContracts, d.SupportedUIHostAPIs, d.ExtensionContractsRequired)
	if err != nil {
		contractPolicy = extensionhost.DefaultContractPolicy()
	}
	extensionhost.NewMetaHandler(contractPolicy, d.ServerVersion).RegisterRoutes(api)
	usergit.NewHandler(d.UserGit, d.Tenancy, d.Authz).RegisterRoutes(api)
	featureflags.NewHandler(d.FeatureFlags, d.FeatureFlagsResolver, d.Tenancy, d.Clusters, d.Authz, d.FeatureFlagEnvOverrides).RegisterRoutes(api)
	auditapi.NewHandler(d.DB, d.AuditStore, d.Tenancy, d.Authz).
		WithAuditServiceIdentities(d.AuditServiceIdentities).RegisterRoutes(api)
}
