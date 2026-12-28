package main

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/agentgateway"
	"github.com/7K-Inari/inari-server/internal/inventory"
	"github.com/7K-Inari/inari-server/internal/platformresources"
	"github.com/7K-Inari/inari-server/internal/types"
)

type fakeInventorySink struct {
	calls int
	org   string
}

func (f *fakeInventorySink) ApplyStatus(_ context.Context, orgID, _ string, _ inventory.StatusUpdate) (bool, error) {
	f.calls++
	f.org = orgID
	return true, nil
}

type fakePlatformSink struct {
	calls int
	got   platformresources.StatusUpdate
}

func (f *fakePlatformSink) ApplyStatus(_ context.Context, _ string, upd platformresources.StatusUpdate) (bool, error) {
	f.calls++
	f.got = upd
	return true, nil
}

func TestMaintenanceEntrypointComposition(t *testing.T) {
	raw, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "runMaintenance(") {
		t.Fatal("server image has no maintenance entrypoint")
	}
	if _, err := os.Stat("maintenance.go"); err != nil {
		t.Fatalf("maintenance implementation is missing: %v", err)
	}
}

func TestProductionRealmSecurityComposition(t *testing.T) {
	raw, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	for _, want := range []string{
		"KeycloakAccessTokenLifespanSeconds",
		"NewCompositeReadiness(database, fgaStore, initialGate, keycloakSecurityGate)",
		"keycloakSecurityGate.Validate",
	} {
		if !strings.Contains(source, want) {
			t.Errorf("realm security composition missing %q", want)
		}
	}
	if _, err := os.Stat("realm_security.go"); err != nil {
		t.Fatalf("realm security adapter is missing: %v", err)
	}
}

func TestAgentDomainObservationComposition(t *testing.T) {
	raw, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	stream, err := os.ReadFile("../../internal/agentgateway/stream.go")
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	for _, want := range []string{
		"agentMetrics := metrics.NewAgentGatewayMetrics(sessionMetrics)",
		"WithMetrics(agentMetrics)",
		"agentgateway.ObservationInterceptor(agentMetrics)",
	} {
		if !strings.Contains(source, want) {
			t.Errorf("agent observation composition missing %q", want)
		}
	}
	if strings.Count(source, "agentgateway.ObservationInterceptor(agentMetrics)") < 2 {
		t.Error("registration and authenticated agent Connect servers must both observe attempts")
	}
	if !strings.Contains(string(stream), "markStreamEstablished(ctx)") {
		t.Error("stream establishment is not marked after the handshake response")
	}
}

func TestOutboxHandlerCompositionUsesCanonicalBuilder(t *testing.T) {
	raw, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	if !strings.Contains(source, "buildOutboxHandlers(outboxHandlerDeps{") {
		t.Fatal("main does not use the canonical outbox handler builder")
	}
	if strings.Contains(source, "[]audit.NamedHandler{") {
		t.Fatal("main still owns a separate handler literal")
	}
}

func TestMetricsPrivateListenerComposition(t *testing.T) {
	raw, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	lifecycle, err := os.ReadFile("lifecycle.go")
	if err != nil {
		t.Fatal(err)
	}
	source := strings.Join(strings.Fields(string(raw)+string(lifecycle)), " ")
	for _, want := range []string{
		"ServiceName: \"inari-server\"",
		"ServiceVersion: cfg.ServerVersion",
		"ServiceInstanceID: instanceID",
		"DeploymentEnvironment: cfg.DeploymentEnvironment",
		"OTLPEnabled: cfg.OTLPMetricsEnabled",
		"AgentSessions: sessionMetrics",
		"RuntimeMetricsEnabled: true",
		"sessionMetrics := &metrics.AgentSessionMetricsState{}",
		"Addr: cfg.MetricsAddr",
		"ReadHeaderTimeout:",
		"metricsShutdown",
		"metricsServer.Shutdown",
		"metrics.ConnectResultInterceptor()",
	} {
		if !strings.Contains(source, want) {
			t.Errorf("private metrics composition missing %q", want)
		}
	}
	if strings.Contains(string(raw), `router.Handle("/metrics", metricsHandler)`) {
		t.Error("application router still exposes the private metrics handler")
	}
}

func TestGatewayLifecycleComposition(t *testing.T) {
	raw, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	lifecycle, err := os.ReadFile("lifecycle.go")
	if err != nil {
		t.Fatal(err)
	}
	source := strings.Join(strings.Fields(string(raw)+string(lifecycle)), " ")
	for _, want := range []string{
		"InstanceID: instanceID",
		"instanceID := cfg.AgentInstanceID",
		"SessionTTL: cfg.AgentSessionTTL",
		"CommandPollInterval: cfg.AgentCommandPollInterval",
		"ListenerReconnectMax: cfg.AgentListenerReconnectMax",
		"gateway.Run(runtime.Context())",
		"waitForServerAndShutdown(ctx, srv, metricsServer, metricsShutdown, gateway, runtime, errCh",
		"runtime.Stop()",
		"gateway.Shutdown(",
	} {
		if !strings.Contains(source, want) {
			t.Errorf("gateway lifecycle composition missing %q", want)
		}
	}
	if strings.Index(source, "gateway.Run(runtime.Context())") > strings.Index(source, "srv.ListenAndServe()") {
		t.Error("Gateway.Run must precede the HTTP listener")
	}
}

func TestAuthorizationRebuildAndReadinessComposition(t *testing.T) {
	raw, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	for _, want := range []string{
		"authzrebuild.NewPostgresSourceFromDB(database)",
		"authzrebuild.NewRebuilder(authzSource, fgaInvalidating)",
		"httpserver.NewInitialReconciliationGate()",
		"httpserver.NewCompositeReadiness(database, fgaStore, initialGate, keycloakSecurityGate)",
		"authz.NewOrgRoleSync(fgaInvalidating, projectionSource)",
		"runInitialAuthorization(",
	} {
		if !strings.Contains(source, want) {
			t.Errorf("authorization composition missing %q", want)
		}
	}
	if strings.Contains(source, "roleSync.SyncOnce") {
		t.Error("startup still uses a log-and-continue role-only synchronization")
	}
}

func TestSensitiveAuthorizationComposition(t *testing.T) {
	raw, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	for _, want := range []string{
		"authz.NewFreshCheckAuthorizer(authorizer, authz.NewAuthorizer(fgaStore)",
		"authz.RelationTenantAdmin",
		"authz.RelationOrgCreator",
		"authz.RelationTenantIdentityManage",
		"authz.RelationExtensionsManage",
		"Authz:    freshAuthorizer",
	} {
		if !strings.Contains(source, want) {
			t.Errorf("main composition missing %q", want)
		}
	}
}

func TestStatusSinkRouterRouting(t *testing.T) {
	inv := &fakeInventorySink{}
	plat := &fakePlatformSink{}
	r := statusSinkRouter{inv: inv, plat: plat}
	ctx := context.Background()

	observed := time.Date(2026, 9, 11, 10, 0, 0, 0, time.UTC)
	platformKinds := []string{
		"TenantRealm.identity.inari.io",
		"TenantClient.identity.inari.io",
		"DNSEndpoint.externaldns.k8s.io",
		"TenantNamespace.stacks.inari.io",
	}
	for _, kind := range platformKinds {
		if _, err := r.ApplyStatus(ctx, "org:1", "cluster-1", agentgateway.StatusUpdate{
			Resource:   types.ResourceRef{Kind: kind, Name: "acme"},
			Health:     "healthy",
			Message:    "ok",
			ObservedAt: observed,
		}); err != nil {
			t.Fatalf("ApplyStatus(%q): %v", kind, err)
		}
	}
	if plat.calls != len(platformKinds) {
		t.Errorf("platform sink calls = %d, want %d", plat.calls, len(platformKinds))
	}
	if inv.calls != 0 {
		t.Errorf("inventory sink calls = %d, want 0", inv.calls)
	}
	if plat.got.Resource.Name != "acme" || plat.got.Health != "healthy" ||
		plat.got.Message != "ok" || !plat.got.ObservedAt.Equal(observed) {
		t.Errorf("platform update = %+v, want resource/health/message/observedAt forwarded", plat.got)
	}

	// Inventory kinds still route to the inventory sink only, with the
	// session org threaded through (tenant scoping for the status fold).
	if _, err := r.ApplyStatus(ctx, "org:1", "cluster-1", agentgateway.StatusUpdate{
		Resource: types.ResourceRef{Kind: "Deployment", Name: "web", Namespace: "default"},
		Health:   "degraded",
	}); err != nil {
		t.Fatal(err)
	}
	if inv.calls != 1 {
		t.Errorf("inventory sink calls = %d, want 1", inv.calls)
	}
	if inv.org != "org:1" {
		t.Errorf("inventory sink org = %q, want org:1", inv.org)
	}
	if plat.calls != len(platformKinds) {
		t.Errorf("platform sink calls = %d, want still %d", plat.calls, len(platformKinds))
	}
}
