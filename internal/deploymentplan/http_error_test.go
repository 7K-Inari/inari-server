package deploymentplan

import (
	"testing"

	"github.com/7K-Inari/inari-server/internal/inventory"
)

func TestHTTPErrorMapsMissingInstanceToNotFound(t *testing.T) {
	err := httpError(inventory.ErrInstanceNotFound)
	withStatus, ok := err.(interface{ GetStatus() int })
	if !ok {
		t.Fatalf("httpError returned %T without an HTTP status", err)
	}
	if got := withStatus.GetStatus(); got != 404 {
		t.Fatalf("httpError status = %d, want 404", got)
	}
}
