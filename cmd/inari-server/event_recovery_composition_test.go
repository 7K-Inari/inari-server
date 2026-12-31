package main

import (
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestEventRecoveryHelperUsesCanonicalWorkerComposition(t *testing.T) {
	production := newWorkerOptionsFromSource(t, "main.go")
	helper := newWorkerOptionsFromSource(t, "event_recovery_helper_test.go")
	filtered := make([]string, 0, len(helper))
	beforeOutcome := 0
	for _, option := range helper {
		if strings.HasPrefix(option, "audit.WithBeforeOutcome") {
			beforeOutcome++
			continue
		}
		filtered = append(filtered, option)
	}
	if beforeOutcome != 1 {
		t.Fatalf("helper WithBeforeOutcome count = %d, want exactly one", beforeOutcome)
	}
	if !reflect.DeepEqual(filtered, production) {
		t.Fatalf("helper/production worker options differ:\nhelper=%v\nproduction=%v", filtered, production)
	}
	helperRaw, err := os.ReadFile("event_recovery_helper_test.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{"buildOutboxHandlers(outboxHandlerDeps{", "EventRecoveryHandler", "iam-reprojection", "OpenExistingOpenFGAStoreV2", "NewReprojectionHandler"} {
		if !strings.Contains(string(helperRaw), required) {
			t.Errorf("helper canonical composition is missing %q", required)
		}
	}
}

func TestEventRecoveryHelperNeverSkipsUnselectedInvocation(t *testing.T) {
	raw, err := os.ReadFile("event_recovery_helper_test.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "t.Skip") {
		t.Fatal("helper must not record a required-test SKIP; unselected invocation is an explicit no-op guard")
	}
	if !strings.Contains(string(raw), "os.Getenv(eventRecoveryHelperModeEnv) != eventRecoveryHelperMode") {
		t.Fatal("helper explicit-selection guard is missing")
	}
}

func TestProductionSourcesExcludeEventRecoveryHelper(t *testing.T) {
	if err := assertNoRecoveryHelperMarkers(t, "."); err != nil {
		t.Fatal(err)
	}
	withMarker := t.TempDir()
	if err := os.WriteFile(filepath.Join(withMarker, "main.go"), []byte("package main\n// INARI_TEST_EVENT_RECOVERY_HELPER must not appear in production\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := assertNoRecoveryHelperMarkers(t, withMarker); err == nil {
		t.Fatal("negative control: production helper marker was not rejected")
	}
}

func newWorkerOptionsFromSource(t *testing.T, path string) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	var options []string
	ast.Inspect(f, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || !isAuditNewWorker(call) {
			return true
		}
		if options != nil {
			t.Fatalf("%s contains multiple audit.NewWorker calls", path)
		}
		options = []string{}
		for _, arg := range call.Args[4:] {
			option, ok := arg.(*ast.CallExpr)
			if !ok {
				t.Fatalf("%s worker option is not a call: %T", path, arg)
			}
			var rendered strings.Builder
			if err := format.Node(&rendered, token.NewFileSet(), option); err != nil {
				t.Fatal(err)
			}
			options = append(options, rendered.String())
		}
		return true
	})
	if len(options) == 0 {
		t.Fatalf("%s has no audit.NewWorker options", path)
	}
	return options
}

func isAuditNewWorker(call *ast.CallExpr) bool {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "NewWorker" {
		return false
	}
	pkg, ok := selector.X.(*ast.Ident)
	return ok && pkg.Name == "audit"
}

func assertNoRecoveryHelperMarkers(t *testing.T, dir string) error {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		if strings.Contains(string(raw), "INARI_TEST_EVENT_RECOVERY_") || strings.Contains(string(raw), "event-recovery-before-outcome-v1") {
			return fmt.Errorf("production source %s contains a recovery helper marker", name)
		}
	}
	return nil
}
