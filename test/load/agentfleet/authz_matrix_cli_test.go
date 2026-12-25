package agentfleet

import (
	"context"
	"strings"
	"testing"
)

func TestPermissionMatrixCLIRequiresExecuteAndPreflight(t *testing.T) {
	if err := RunCLI(context.Background(), []string{"authz-matrix"}); err == nil || !strings.Contains(err.Error(), "--execute") {
		t.Fatalf("missing --execute error = %v", err)
	}
	if err := RunCLI(context.Background(), []string{"authz-matrix", "--execute", "--run-id", "e2e-matrix-load"}); err == nil || !strings.Contains(err.Error(), "preflight") {
		t.Fatalf("missing approved preflight error = %v", err)
	}
}
