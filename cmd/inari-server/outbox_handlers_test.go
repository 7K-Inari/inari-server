package main

import (
	"testing"

	"github.com/7K-Inari/inari-server/internal/metrics"
)

func TestCanonicalOutboxHandlerRegistrations(t *testing.T) {
	handlers := buildOutboxHandlers(outboxHandlerDeps{})
	want := []string{
		"authz-tuple-writer",
		"resource-target-authz",
		"notifications",
		"orchestrator-resume",
		"policy-distribute",
		"tzf-resume",
		"tenant-deletion-resume",
		"fleet-resume",
		"scaffold-resume",
		"addons-fleet-reconcile",
		"clusterdex-reconcile",
		"git-webhook-finalizer",
		"rbac-materialize",
	}
	if len(handlers) != len(want) {
		t.Fatalf("handler count = %d, want %d", len(handlers), len(want))
	}
	seen := map[string]bool{}
	for i, handler := range handlers {
		if handler.Name() != want[i] {
			t.Errorf("handler %d = %q, want %q", i, handler.Name(), want[i])
		}
		if handler.Handler == nil || len(handler.EventTypes()) == 0 {
			t.Errorf("handler %q has no implementation or event subscriptions", handler.Name())
		}
		if seen[handler.Name()] {
			t.Errorf("duplicate handler %q", handler.Name())
		}
		if !metrics.IsRegisteredOutboxHandler(handler.Name()) {
			t.Errorf("production handler %q is not accepted by the last-success allowlist", handler.Name())
		}
		seen[handler.Name()] = true
	}
}
