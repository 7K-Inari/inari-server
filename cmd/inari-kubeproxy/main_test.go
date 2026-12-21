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
	if !strings.Contains(source, "Authz:       authz.NewAuthorizer(fgaStore)") {
		t.Fatal("ProxyConfig.Authz is not composed from the direct OpenFGA authorizer")
	}
	if strings.Contains(source, "NewCachedAuthorizer") {
		t.Fatal("kubectl proxy must not use cached authorization decisions")
	}
}
