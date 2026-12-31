package main

import (
	"os"
	"strings"
	"testing"
)

func TestKubectlProxyUsesFreshAuthorizationComposition(t *testing.T) {
	raw, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	for _, want := range []string{
		"authz.NewOpenFGAStoreV2(",
		"authz.NewOrganizationStoreResolver(fgaStore)",
		"authz.NewDirectSemanticAuthorizer(organizationStores)",
		"kubeproxy.NewSemanticChecker(",
		"kubeproxy.NewSemanticProxyHandler(",
	} {
		if !strings.Contains(source, want) {
			t.Errorf("semantic kubectl composition missing %q", want)
		}
	}
	for _, forbidden := range []string{"NewCachedAuthorizer", "authz.NewOpenFGAStore(ctx", "Authz:       authz.NewAuthorizer(fgaStore)"} {
		if strings.Contains(source, forbidden) {
			t.Errorf("kubectl proxy retains legacy/cached authorization %q", forbidden)
		}
	}
}

func TestKubeproxyTelemetryComposition(t *testing.T) {
	raw, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	for _, want := range []string{
		`ServiceName:           "inari-kubeproxy"`,
		"ServiceVersion:        buildinfo.Version",
		"DeploymentEnvironment: cfg.DeploymentEnvironment",
		"OTLPEnabled:           cfg.OTLPMetricsEnabled",
		"RuntimeMetricsEnabled: true",
		"Addr:              cfg.MetricsAddr",
		"ReadHeaderTimeout: 5 * time.Second",
		"kubeproxy.NewMetrics(sessions)",
	} {
		if !strings.Contains(source, want) {
			t.Errorf("kubeproxy telemetry composition missing %q", want)
		}
	}
	for _, forbidden := range []string{"MetricsHandler: metricsHandler", "metrics.New()"} {
		if strings.Contains(source, forbidden) {
			t.Errorf("kubeproxy retains legacy/public metrics composition %q", forbidden)
		}
	}

	router, err := os.ReadFile("../../internal/kubeproxy/server.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"MetricsHandler", `r.Handle("/metrics"`} {
		if strings.Contains(string(router), forbidden) {
			t.Errorf("public application router retains metrics exposure %q", forbidden)
		}
	}
}

func TestBoundedTelemetryShutdownComposition(t *testing.T) {
	raw, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	lifecycle, err := os.ReadFile("lifecycle.go")
	if err == nil {
		source += string(lifecycle)
	}
	for _, want := range []string{"waitForKubeproxyShutdown(", "proxyMetrics.Close", "metricsShutdown(shutdownCtx)"} {
		if !strings.Contains(source, want) {
			t.Errorf("bounded telemetry shutdown composition missing %q", want)
		}
	}
}

func TestKubeproxyImageInjectsVersionMetadata(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/docker/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	if !strings.Contains(source, "go build -trimpath -ldflags=\"-s -w -X github.com/7K-Inari/inari-server/internal/buildinfo.Version=${VERSION}\" -o /out/inari-kubeproxy") {
		t.Fatal("kubeproxy image does not inject buildinfo.Version")
	}
}
