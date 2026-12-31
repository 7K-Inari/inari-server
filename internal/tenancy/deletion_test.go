package tenancy

import (
	"context"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/types"
)

func TestFGACleanupRequiresSemanticProjection(t *testing.T) {
	deleter := &Deleter{}
	err := deleter.stepFGACleanup(context.Background(), &types.TenantDeletion{OrgID: "org:1"})
	if err == nil || !strings.Contains(err.Error(), "semantic IAM projection is required") {
		t.Fatalf("cleanup without semantic projection error = %v", err)
	}
}
