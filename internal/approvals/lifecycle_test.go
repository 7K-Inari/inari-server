package approvals

import (
	"testing"

	"github.com/7K-Inari/inari-server/internal/types"
)

func TestValidLifecycleAction(t *testing.T) {
	if !ValidLifecycleAction(types.ApprovalActionTenantZoneVend) {
		t.Error("tenant_zone.vend should be valid")
	}
	if !ValidLifecycleAction(types.ApprovalActionTenantZoneDecommission) {
		t.Error("tenant_zone.decommission should be valid")
	}
	if ValidLifecycleAction("bogus.action") {
		t.Error("unknown action must be rejected")
	}
}
