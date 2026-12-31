package config

import (
	"reflect"
	"testing"
)

func TestLoadDefaults(t *testing.T) {
	t.Setenv("INARI_HTTP_ADDR", "")
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.HTTPAddr != ":8080" {
		t.Errorf("HTTPAddr = %q, want :8080", c.HTTPAddr)
	}
	if c.KeycloakRealm != "inari" {
		t.Errorf("KeycloakRealm = %q, want inari", c.KeycloakRealm)
	}
	if c.PlatformAdminGroup != "platform-admins" {
		t.Errorf("PlatformAdminGroup = %q, want platform-admins", c.PlatformAdminGroup)
	}
	if c.PlatformCatalogCuratorGroup != "platform-catalog-curators" {
		t.Errorf("PlatformCatalogCuratorGroup = %q, want platform-catalog-curators", c.PlatformCatalogCuratorGroup)
	}
	if c.PlatformGroupSyncInterval.Seconds() != 30 {
		t.Errorf("PlatformGroupSyncInterval = %v, want 30s", c.PlatformGroupSyncInterval)
	}
	if c.OrgGroupSyncInterval.Seconds() != 30 {
		t.Errorf("OrgGroupSyncInterval = %v, want 30s", c.OrgGroupSyncInterval)
	}
	if c.ScaffoldReconcileInterval.Seconds() != 30 {
		t.Errorf("ScaffoldReconcileInterval = %v, want 30s", c.ScaffoldReconcileInterval)
	}
	if c.ScaffoldStepMaxAttempts != 5 {
		t.Errorf("ScaffoldStepMaxAttempts = %d, want 5", c.ScaffoldStepMaxAttempts)
	}
	if c.ScaffoldGitOrg != "" {
		t.Errorf("ScaffoldGitOrg = %q, want empty", c.ScaffoldGitOrg)
	}
	if c.TrustedSourcesFile != "" {
		t.Errorf("TrustedSourcesFile = %q, want empty", c.TrustedSourcesFile)
	}
	if c.ScaffoldRunTTL.Hours() != 168 {
		t.Errorf("ScaffoldRunTTL = %v, want 168h", c.ScaffoldRunTTL)
	}
	if c.LeaderLeaseTTL.Seconds() != 10 {
		t.Errorf("LeaderLeaseTTL = %v, want 10s", c.LeaderLeaseTTL)
	}
}

func TestExtensionContractRequiredSwitchRemoved(t *testing.T) {
	if _, ok := reflect.TypeOf(Config{}).FieldByName("ExtensionContractsRequired"); ok {
		t.Fatal("optional extension declaration switch must be removed")
	}
}

func TestExtensionContractDefaultsAndOverrides(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.SupportedPluginContracts) != 1 || c.SupportedPluginContracts[0] != "inari.plugin.v1" {
		t.Fatalf("SupportedPluginContracts = %v", c.SupportedPluginContracts)
	}
	if len(c.SupportedUIHostAPIs) != 1 || c.SupportedUIHostAPIs[0] != "inari.ui.v1" {
		t.Fatalf("SupportedUIHostAPIs = %v", c.SupportedUIHostAPIs)
	}
	if c.ServerVersion == "" {
		t.Fatal("ServerVersion must not be empty")
	}

	t.Setenv("INARI_SUPPORTED_PLUGIN_CONTRACTS", "inari.plugin.v2, inari.plugin.v1")
	t.Setenv("INARI_SUPPORTED_UI_HOST_APIS", "inari.ui.v2,inari.ui.v1")
	t.Setenv("INARI_SERVER_VERSION", "4.1.0-test")
	c, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.SupportedPluginContracts) != 2 || c.SupportedPluginContracts[0] != "inari.plugin.v1" || c.SupportedPluginContracts[1] != "inari.plugin.v2" {
		t.Fatalf("override plugin contracts = %v", c.SupportedPluginContracts)
	}
	if len(c.SupportedUIHostAPIs) != 2 || c.ServerVersion != "4.1.0-test" {
		t.Fatalf("override UI/version = %v %q", c.SupportedUIHostAPIs, c.ServerVersion)
	}
}

func TestExtensionContractInvalidSupportSetFails(t *testing.T) {
	t.Setenv("INARI_SUPPORTED_PLUGIN_CONTRACTS", "not-a-contract")
	if _, err := Load(); err == nil {
		t.Fatal("expected malformed supported plugin contract failure")
	}
}

func configStringField(t *testing.T, c *Config, name string) string {
	t.Helper()
	field := reflect.ValueOf(c).Elem().FieldByName(name)
	if !field.IsValid() {
		t.Fatalf("Config.%s is not defined", name)
	}
	return field.String()
}

func TestMetricsListenerConfigDefaultsAndOverrides(t *testing.T) {
	t.Setenv("INARI_HTTP_ADDR", "")
	t.Setenv("INARI_METRICS_ADDR", "")
	t.Setenv("INARI_DEPLOYMENT_ENVIRONMENT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := configStringField(t, c, "MetricsAddr"); got != ":9090" {
		t.Errorf("MetricsAddr = %q, want :9090", got)
	}
	if got := configStringField(t, c, "DeploymentEnvironment"); got != "development" {
		t.Errorf("DeploymentEnvironment = %q, want development", got)
	}
	enabled := reflect.ValueOf(c).Elem().FieldByName("OTLPMetricsEnabled")
	if !enabled.IsValid() {
		t.Fatal("Config.OTLPMetricsEnabled is not defined")
	}
	if enabled.Bool() {
		t.Error("OTLP metrics export enabled without an endpoint")
	}

	t.Setenv("INARI_METRICS_ADDR", ":9191")
	t.Setenv("INARI_DEPLOYMENT_ENVIRONMENT", "staging")
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "http://127.0.0.1:4318")
	c, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := configStringField(t, c, "MetricsAddr"); got != ":9191" {
		t.Errorf("MetricsAddr override = %q, want :9191", got)
	}
	if got := configStringField(t, c, "DeploymentEnvironment"); got != "staging" {
		t.Errorf("DeploymentEnvironment override = %q, want staging", got)
	}
	if !reflect.ValueOf(c).Elem().FieldByName("OTLPMetricsEnabled").Bool() {
		t.Error("metrics-specific OTLP endpoint did not enable export")
	}
}

func TestMetricsListenerConfigRejectsCollisionAndInvalidEnvironment(t *testing.T) {
	t.Setenv("INARI_HTTP_ADDR", ":8080")
	t.Setenv("INARI_METRICS_ADDR", ":8080")
	if _, err := Load(); err == nil {
		t.Error("Load accepted identical application and metrics listeners")
	}
	t.Setenv("INARI_METRICS_ADDR", ":9090")
	t.Setenv("INARI_DEPLOYMENT_ENVIRONMENT", "qa")
	if _, err := Load(); err == nil {
		t.Error("Load accepted a noncanonical deployment environment")
	}
}

func TestLoadEnvOverride(t *testing.T) {
	t.Setenv("INARI_HTTP_ADDR", ":9090")
	t.Setenv("INARI_METRICS_ADDR", ":9191")
	t.Setenv("INARI_OUTBOX_POLL_INTERVAL", "5s")
	t.Setenv("INARI_PLATFORM_ADMIN_GROUP", "root-admins")
	t.Setenv("INARI_PLATFORM_GROUP_SYNC_INTERVAL", "10s")
	t.Setenv("INARI_ORG_GROUP_SYNC_INTERVAL", "15s")
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.HTTPAddr != ":9090" {
		t.Errorf("HTTPAddr = %q, want :9090", c.HTTPAddr)
	}
	if c.OutboxPollInterval.Seconds() != 5 {
		t.Errorf("OutboxPollInterval = %v, want 5s", c.OutboxPollInterval)
	}
	if c.PlatformAdminGroup != "root-admins" {
		t.Errorf("PlatformAdminGroup = %q, want root-admins", c.PlatformAdminGroup)
	}
	if c.PlatformGroupSyncInterval.Seconds() != 10 {
		t.Errorf("PlatformGroupSyncInterval = %v, want 10s", c.PlatformGroupSyncInterval)
	}
	if c.OrgGroupSyncInterval.Seconds() != 15 {
		t.Errorf("OrgGroupSyncInterval = %v, want 15s", c.OrgGroupSyncInterval)
	}
}

func TestESOSecretNamespaceEnv(t *testing.T) {
	// Default: empty — the agentgateway withDefaults keeps inari-system
	// (correct for real tenant clusters).
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.ESOSecretNamespace != "" {
		t.Errorf("ESOSecretNamespace = %q, want empty default", c.ESOSecretNamespace)
	}
	// The e2e env sets it to the e2e agent's dedicated namespace (the
	// handshake's secret-delivery reference must point where the agent
	// actually runs — inari-system is the platform agent's, hands off).
	t.Setenv("INARI_ESO_SECRET_NAMESPACE", "inari-e2e-agent")
	c, err = Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.ESOSecretNamespace != "inari-e2e-agent" {
		t.Errorf("ESOSecretNamespace = %q, want inari-e2e-agent", c.ESOSecretNamespace)
	}
}

func TestAgentCompatDefaults(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.AgentSupportedRange != "" {
		t.Errorf("AgentSupportedRange = %q, want empty", c.AgentSupportedRange)
	}
	if c.AgentRecommendedVersion != "" {
		t.Errorf("AgentRecommendedVersion = %q, want empty", c.AgentRecommendedVersion)
	}
	if c.AgentFloatLatest {
		t.Error("AgentFloatLatest = true, want false")
	}
}

func TestAgentCompatEnvOverride(t *testing.T) {
	t.Setenv("INARI_AGENT_SUPPORTED_RANGE", ">=0.5.0 <0.6.0")
	t.Setenv("INARI_AGENT_RECOMMENDED_VERSION", "0.5.1")
	t.Setenv("INARI_AGENT_FLOAT_LATEST", "true")
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.AgentSupportedRange != ">=0.5.0 <0.6.0" {
		t.Errorf("AgentSupportedRange = %q, want >=0.5.0 <0.6.0", c.AgentSupportedRange)
	}
	if c.AgentRecommendedVersion != "0.5.1" {
		t.Errorf("AgentRecommendedVersion = %q, want 0.5.1", c.AgentRecommendedVersion)
	}
	if !c.AgentFloatLatest {
		t.Error("AgentFloatLatest = false, want true")
	}
}

func TestAgentCompatInvalidRangeFails(t *testing.T) {
	t.Setenv("INARI_AGENT_SUPPORTED_RANGE", "not-a-range")
	if _, err := Load(); err == nil {
		t.Fatal("Load: expected error for invalid INARI_AGENT_SUPPORTED_RANGE")
	}
}

func TestAgentStreamMaxRecvBytesDefault(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.AgentStreamMaxRecvBytes != 8<<20 {
		t.Errorf("AgentStreamMaxRecvBytes = %d, want %d (8MiB)", c.AgentStreamMaxRecvBytes, 8<<20)
	}
}

func TestAgentStreamMaxRecvBytesEnvOverride(t *testing.T) {
	t.Setenv("INARI_AGENT_STREAM_MAX_RECV_BYTES", "134217728")
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.AgentStreamMaxRecvBytes != 128<<20 {
		t.Errorf("AgentStreamMaxRecvBytes = %d, want %d (128MiB)", c.AgentStreamMaxRecvBytes, 128<<20)
	}
}

func TestAgentStreamMaxRecvBytesInvalidFallsBack(t *testing.T) {
	t.Setenv("INARI_AGENT_STREAM_MAX_RECV_BYTES", "not-a-number")
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.AgentStreamMaxRecvBytes != 8<<20 {
		t.Errorf("AgentStreamMaxRecvBytes = %d, want default %d on invalid env", c.AgentStreamMaxRecvBytes, 8<<20)
	}
}

func TestGitStateRepoOrgEnvOverride(t *testing.T) {
	t.Setenv("INARI_GIT_STATE_REPO_ORG", "7k-group")
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.GitStateRepoOrg != "7k-group" {
		t.Errorf("GitStateRepoOrg = %q, want 7k-group", c.GitStateRepoOrg)
	}
}

func TestScaffoldEnvOverride(t *testing.T) {
	t.Setenv("INARI_SCAFFOLD_RECONCILE_INTERVAL", "10s")
	t.Setenv("INARI_SCAFFOLD_STEP_MAX_ATTEMPTS", "3")
	t.Setenv("INARI_SCAFFOLD_GIT_ORG", "inari-apps")
	t.Setenv("INARI_SCAFFOLD_TEMPLATE_CACHE_DIR", "/srv/template-cache")
	t.Setenv("INARI_SCAFFOLD_RUN_TTL", "24h")
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.ScaffoldReconcileInterval.Seconds() != 10 {
		t.Errorf("ScaffoldReconcileInterval = %v, want 10s", c.ScaffoldReconcileInterval)
	}
	if c.ScaffoldStepMaxAttempts != 3 {
		t.Errorf("ScaffoldStepMaxAttempts = %d, want 3", c.ScaffoldStepMaxAttempts)
	}
	if c.ScaffoldGitOrg != "inari-apps" {
		t.Errorf("ScaffoldGitOrg = %q, want inari-apps", c.ScaffoldGitOrg)
	}
	if c.ScaffoldTemplateCacheDir != "/srv/template-cache" {
		t.Errorf("ScaffoldTemplateCacheDir = %q, want /srv/template-cache", c.ScaffoldTemplateCacheDir)
	}
	if c.ScaffoldRunTTL.Hours() != 24 {
		t.Errorf("ScaffoldRunTTL = %v, want 24h", c.ScaffoldRunTTL)
	}
}

func TestIdentityScopesDefault(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(c.IdentityScopes) == 0 || c.IdentityScopes[0].Audience != "inari-server" {
		t.Errorf("IdentityScopes = %v, want built-in default", c.IdentityScopes)
	}
	// The kubectl-access audience must be in the built-in catalog (plan §5.4).
	var k8s bool
	for _, s := range c.IdentityScopes {
		if s.Audience == "kubernetes" {
			k8s = true
		}
	}
	if !k8s {
		t.Errorf("IdentityScopes = %v, want a kubernetes audience entry", c.IdentityScopes)
	}
}

func TestIdentityScopesEnvOverride(t *testing.T) {
	t.Setenv("INARI_IDENTITY_SCOPES", `[{"audience":"svc-a","scopes":["x","y"]}]`)
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(c.IdentityScopes) != 1 || c.IdentityScopes[0].Audience != "svc-a" || len(c.IdentityScopes[0].Scopes) != 2 {
		t.Errorf("IdentityScopes = %v", c.IdentityScopes)
	}
}

func TestIdentityScopesInvalidFallsBack(t *testing.T) {
	t.Setenv("INARI_IDENTITY_SCOPES", `not-json`)
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(c.IdentityScopes) == 0 || c.IdentityScopes[0].Audience != "inari-server" {
		t.Errorf("IdentityScopes = %v, want fallback default", c.IdentityScopes)
	}
}

func TestCacheEnvDefaults(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.CacheBackend != "memory" {
		t.Errorf("CacheBackend = %q, want memory", c.CacheBackend)
	}
	if c.RedisURL != "redis://localhost:6379/0" {
		t.Errorf("RedisURL = %q, want redis://localhost:6379/0", c.RedisURL)
	}
	if c.CachePEPTTL.Seconds() != 2 {
		t.Errorf("CachePEPTTL = %v, want 2s", c.CachePEPTTL)
	}
	if c.CacheTenantTTL.Seconds() != 10 {
		t.Errorf("CacheTenantTTL = %v, want 10s", c.CacheTenantTTL)
	}
	if c.CacheMemoryMaxEntries != 10000 {
		t.Errorf("CacheMemoryMaxEntries = %d, want 10000", c.CacheMemoryMaxEntries)
	}
}

func TestCacheEnvOverride(t *testing.T) {
	t.Setenv("INARI_CACHE_BACKEND", "redis")
	t.Setenv("INARI_REDIS_URL", "redis://cache:6379/1")
	t.Setenv("INARI_CACHE_PEP_TTL", "5s")
	t.Setenv("INARI_CACHE_TENANT_TTL", "30s")
	t.Setenv("INARI_CACHE_MEMORY_MAX_ENTRIES", "500")
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.CacheBackend != "redis" {
		t.Errorf("CacheBackend = %q, want redis", c.CacheBackend)
	}
	if c.RedisURL != "redis://cache:6379/1" {
		t.Errorf("RedisURL = %q", c.RedisURL)
	}
	if c.CachePEPTTL.Seconds() != 5 {
		t.Errorf("CachePEPTTL = %v, want 5s", c.CachePEPTTL)
	}
	if c.CacheTenantTTL.Seconds() != 30 {
		t.Errorf("CacheTenantTTL = %v, want 30s", c.CacheTenantTTL)
	}
	if c.CacheMemoryMaxEntries != 500 {
		t.Errorf("CacheMemoryMaxEntries = %d, want 500", c.CacheMemoryMaxEntries)
	}
}

func TestCacheBackendInvalid(t *testing.T) {
	t.Setenv("INARI_CACHE_BACKEND", "memcached")
	if _, err := Load(); err == nil {
		t.Fatal("Load: want error for unknown cache backend")
	}
}

func TestCacheTTLNonPositive(t *testing.T) {
	for _, tc := range []struct{ key, val string }{
		{"INARI_CACHE_PEP_TTL", "0"},
		{"INARI_CACHE_PEP_TTL", "-5s"},
		{"INARI_CACHE_TENANT_TTL", "0"},
		{"INARI_CACHE_TENANT_TTL", "-1s"},
	} {
		t.Run(tc.key+"="+tc.val, func(t *testing.T) {
			t.Setenv(tc.key, tc.val)
			if _, err := Load(); err == nil {
				t.Fatalf("Load: want error for %s=%s (ttl <= 0 never expires in both backends)", tc.key, tc.val)
			}
		})
	}
}

func TestRoleValid(t *testing.T) {
	t.Setenv("INARI_DATABASE_URL", "postgres://x")
	if _, err := Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
}

func TestGitHubResolverEnv(t *testing.T) {
	t.Setenv("INARI_GITHUB_API_BASE", "https://ghe.example.com/api/v3")
	t.Setenv("INARI_GITHUB_APP_SLUG", "inari-platform")
	t.Setenv("INARI_GITHUB_INSTALL_CACHE_TTL", "10m")
	t.Setenv("INARI_GITHUB_ALLOWED_API_BASES", "ghe.corp.example,ghe2.corp.example")
	t.Setenv("INARI_TENANT_GIT_KEY_MOUNT_ROOT", "/keys")
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.GitHubAPIBase != "https://ghe.example.com/api/v3" {
		t.Errorf("GitHubAPIBase = %q", c.GitHubAPIBase)
	}
	if c.GitHubAppSlug != "inari-platform" {
		t.Errorf("GitHubAppSlug = %q", c.GitHubAppSlug)
	}
	if c.GitHubInstallCacheTTL.Minutes() != 10 {
		t.Errorf("GitHubInstallCacheTTL = %v", c.GitHubInstallCacheTTL)
	}
	if len(c.GitHubAllowedAPIBases) != 2 || c.GitHubAllowedAPIBases[0] != "ghe.corp.example" {
		t.Errorf("GitHubAllowedAPIBases = %v", c.GitHubAllowedAPIBases)
	}
	if c.TenantGitKeyMountRoot != "/keys" {
		t.Errorf("TenantGitKeyMountRoot = %q", c.TenantGitKeyMountRoot)
	}
}

func TestGitHubResolverEnvDefaults(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.GitHubAPIBase != "" {
		t.Errorf("GitHubAPIBase default = %q, want empty (github.com)", c.GitHubAPIBase)
	}
	if c.GitHubInstallCacheTTL.Minutes() != 5 {
		t.Errorf("GitHubInstallCacheTTL default = %v, want 5m", c.GitHubInstallCacheTTL)
	}
	if c.TenantGitKeyMountRoot != "/var/run/inari/tenant-git-keys" {
		t.Errorf("TenantGitKeyMountRoot default = %q", c.TenantGitKeyMountRoot)
	}
}

func TestOptionalBoolEnvThreeState(t *testing.T) {
	const key = "INARI_KUBECTL_ACCESS_ENABLED"

	// Unset: nil — runtime flag wins (kill-switch v2 precedence).
	if v := optionalBoolEnv(key); v != nil {
		t.Errorf("unset: got %v, want nil", *v)
	}

	t.Setenv(key, "")
	if v := optionalBoolEnv(key); v != nil {
		t.Errorf("empty: got %v, want nil", *v)
	}

	t.Setenv(key, "false")
	if v := optionalBoolEnv(key); v == nil || *v {
		t.Errorf("false: got %v, want pointer to false", v)
	}

	t.Setenv(key, "true")
	if v := optionalBoolEnv(key); v == nil || !*v {
		t.Errorf("true: got %v, want pointer to true", v)
	}

	// Unparseable: treated as explicitly set to the safe default (true) — a
	// typoed kill-switch never silently hands control to runtime state.
	t.Setenv(key, "banana")
	if v := optionalBoolEnv(key); v == nil || !*v {
		t.Errorf("invalid: got %v, want pointer to true", v)
	}
}

func TestFlagsProviderEnv(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.FlagsProvider != "" || c.FlagsProviderURL != "" {
		t.Errorf("default: provider=%q url=%q, want both empty", c.FlagsProvider, c.FlagsProviderURL)
	}

	t.Setenv("INARI_FLAGS_PROVIDER", "ofrep")
	t.Setenv("INARI_FLAGS_PROVIDER_URL", "http://flipt:8080")
	c, err = Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.FlagsProvider != "ofrep" || c.FlagsProviderURL != "http://flipt:8080" {
		t.Errorf("provider=%q url=%q", c.FlagsProvider, c.FlagsProviderURL)
	}
}

func TestFlagsProviderValidation(t *testing.T) {
	t.Run("ofrep without URL fails", func(t *testing.T) {
		t.Setenv("INARI_FLAGS_PROVIDER", "ofrep")
		if _, err := Load(); err == nil {
			t.Fatal("want error for ofrep without INARI_FLAGS_PROVIDER_URL")
		}
	})
	t.Run("URL without provider fails", func(t *testing.T) {
		t.Setenv("INARI_FLAGS_PROVIDER_URL", "http://flipt:8080")
		if _, err := Load(); err == nil {
			t.Fatal("want error for INARI_FLAGS_PROVIDER_URL without provider")
		}
	})
	t.Run("unknown provider fails", func(t *testing.T) {
		t.Setenv("INARI_FLAGS_PROVIDER", "flipt-grpc")
		t.Setenv("INARI_FLAGS_PROVIDER_URL", "http://flipt:9000")
		if _, err := Load(); err == nil {
			t.Fatal("want error for unknown provider")
		}
	})
}

func TestKubectlAccessEnabledDefaultsUnset(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.KubectlAccessEnabled != nil {
		t.Errorf("server KubectlAccessEnabled = %v, want nil (unset)", *c.KubectlAccessEnabled)
	}
	kc, err := LoadKubeproxy()
	if err != nil {
		t.Fatalf("LoadKubeproxy: %v", err)
	}
	if kc.KubectlAccessEnabled != nil {
		t.Errorf("kubeproxy KubectlAccessEnabled = %v, want nil (unset)", *kc.KubectlAccessEnabled)
	}
	if c.CacheFlagsTTL.Seconds() != 10 {
		t.Errorf("CacheFlagsTTL = %v, want 10s", c.CacheFlagsTTL)
	}
}

func TestKubeproxyMetricsConfigDefaultsAndOverrides(t *testing.T) {
	t.Setenv("INARI_KUBEPROXY_LISTEN_ADDR", ":8090")
	t.Setenv("INARI_METRICS_ADDR", "")
	t.Setenv("INARI_DEPLOYMENT_ENVIRONMENT", "")
	t.Setenv("INARI_DEPLOYMENT_PROFILE", "")
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")

	cfg, err := LoadKubeproxy()
	if err != nil {
		t.Fatalf("LoadKubeproxy: %v", err)
	}
	value := reflect.ValueOf(cfg).Elem()
	for name, want := range map[string]string{
		"MetricsAddr":           ":9090",
		"DeploymentEnvironment": "development",
	} {
		field := value.FieldByName(name)
		if !field.IsValid() {
			t.Errorf("KubeproxyConfig.%s is not defined", name)
			continue
		}
		if got := field.String(); got != want {
			t.Errorf("KubeproxyConfig.%s = %q, want %q", name, got, want)
		}
	}
	otlp := value.FieldByName("OTLPMetricsEnabled")
	if !otlp.IsValid() {
		t.Error("KubeproxyConfig.OTLPMetricsEnabled is not defined")
	} else if otlp.Bool() {
		t.Error("OTLP metrics export enabled without an endpoint")
	}

	t.Setenv("INARI_METRICS_ADDR", ":9191")
	t.Setenv("INARI_DEPLOYMENT_ENVIRONMENT", "staging")
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "http://127.0.0.1:4318")
	cfg, err = LoadKubeproxy()
	if err != nil {
		t.Fatalf("LoadKubeproxy overrides: %v", err)
	}
	value = reflect.ValueOf(cfg).Elem()
	for name, want := range map[string]string{"MetricsAddr": ":9191", "DeploymentEnvironment": "staging"} {
		field := value.FieldByName(name)
		if !field.IsValid() {
			t.Errorf("KubeproxyConfig.%s is not defined after override", name)
			continue
		}
		if got := field.String(); got != want {
			t.Errorf("%s override = %q, want %q", name, got, want)
		}
	}
	if field := value.FieldByName("OTLPMetricsEnabled"); !field.IsValid() {
		t.Error("KubeproxyConfig.OTLPMetricsEnabled is not defined after override")
	} else if !field.Bool() {
		t.Error("metrics-specific OTLP endpoint did not enable export")
	}
}

func TestKubeproxyMetricsConfigRejectsCollisionAndInvalidEnvironment(t *testing.T) {
	t.Setenv("INARI_KUBEPROXY_LISTEN_ADDR", ":9090")
	t.Setenv("INARI_METRICS_ADDR", ":9090")
	if _, err := LoadKubeproxy(); err == nil {
		t.Error("LoadKubeproxy accepted identical application and metrics listeners")
	}
	t.Setenv("INARI_KUBEPROXY_LISTEN_ADDR", ":8090")
	t.Setenv("INARI_DEPLOYMENT_ENVIRONMENT", "qa")
	if _, err := LoadKubeproxy(); err == nil {
		t.Error("LoadKubeproxy accepted a noncanonical deployment environment")
	}
}
