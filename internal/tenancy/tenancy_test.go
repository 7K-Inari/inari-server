package tenancy

import (
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func TestGroupPath(t *testing.T) {
	got := GroupPath("acme", "platform-team")
	if got != "tenant-acme/platform-team" {
		t.Errorf("GroupPath = %q, want tenant-acme/platform-team", got)
	}
}

func TestDefaultTeams(t *testing.T) {
	if len(DefaultTeams) != 4 {
		t.Fatalf("DefaultTeams = %d, want 4", len(DefaultTeams))
	}
	var haveOrgAdmins bool
	for _, dt := range DefaultTeams {
		if authz.BuiltinRolePermissions(dt.RoleName) == nil {
			t.Errorf("default team %q bound to unknown built-in role %q", dt.Name, dt.RoleName)
		}
		if dt.Name == OrgAdminsTeamName {
			haveOrgAdmins = true
			if dt.RoleName != authz.BuiltinRoleAdmin {
				t.Errorf("org-admins team grants %q, want admin", dt.RoleName)
			}
		}
	}
	if !haveOrgAdmins {
		t.Error("DefaultTeams must include the org-admins anchor team (tenant bootstrap)")
	}
}
