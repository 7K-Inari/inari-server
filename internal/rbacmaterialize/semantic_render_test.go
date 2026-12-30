package rbacmaterialize

import (
	"reflect"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/types"
)

func semanticNativeTeams() []types.Team {
	return []types.Team{
		{ID: "team-1", OrgID: "org:1", Name: "admins", RoleName: "legacy-custom-role", KeycloakGroupPath: "tenant-acme/admins"},
		{ID: "team-2", OrgID: "org:1", Name: "developers", RoleName: "legacy-editor", KeycloakGroupPath: "tenant-acme/developers"},
		{ID: "team-3", OrgID: "org:1", Name: "viewers", RoleName: "legacy-viewer", KeycloakGroupPath: "tenant-acme/viewers"},
	}
}

func TestRenderClusterAccessRBACUsesOnlyConfirmedNativeGrants(t *testing.T) {
	grants := []iam.ClusterAccessGrant{
		{ID: "grant-1", OrgID: "org:1", ClusterID: "cluster-1", TeamID: "team-1", Profile: iam.ClusterAccessAdmin, State: iam.GrantConfirmed},
		{ID: "grant-2", OrgID: "org:1", ClusterID: "cluster-1", TeamID: "team-2", Profile: iam.ClusterAccessEditor, State: iam.GrantProposed},
		{ID: "grant-3", OrgID: "org:1", ClusterID: "cluster-1", TeamID: "team-3", Profile: iam.ClusterAccessViewer, State: iam.GrantDeactivated},
	}
	files, err := RenderClusterAccessRBAC("acme", "cluster-1", semanticNativeTeams(), grants)
	if err != nil {
		t.Fatal(err)
	}
	again, err := RenderClusterAccessRBAC("acme", "cluster-1", semanticNativeTeams(), grants)
	if err != nil || !reflect.DeepEqual(files, again) {
		t.Fatalf("render is not deterministic: %v", err)
	}
	roles := fileByPath(t, files, ClusterRolesPath)
	bindings := fileByPath(t, files, ClusterRoleBindingsPath)
	if got := len(yamlDocs(t, roles)); got != 4 {
		t.Errorf("native profile ClusterRoles = %d, want four reviewed profiles", got)
	}
	if got := len(yamlDocs(t, bindings)); got != 1 {
		t.Fatalf("confirmed bindings = %d, want exactly one", got)
	}
	if !strings.Contains(bindings, "name: tenant-acme-admins-admin") || !strings.Contains(bindings, "name: /tenant-acme/admins") {
		t.Errorf("confirmed binding missing immutable profile/group mapping:\n%s", bindings)
	}
	if strings.Contains(bindings, "team-2") || strings.Contains(bindings, "team-3") || strings.Contains(bindings, "developers") || strings.Contains(bindings, "viewers") {
		t.Errorf("proposed/deactivated grant rendered a binding:\n%s", bindings)
	}
	if strings.Contains(roles, "legacy-custom-role") || strings.Contains(bindings, "legacy-custom-role") {
		t.Error("legacy Team.RoleName influenced native rendering")
	}
	for _, fragment := range []string{`apiGroups: ["*"]`, `resources: ["*"]`} {
		if !strings.Contains(roles, fragment) {
			t.Errorf("new CRDs are not covered by native wildcard fragment %q", fragment)
		}
	}
	if strings.Contains(roles, "widgets.acme.example") || strings.Contains(roles, "iam1_") || strings.Contains(bindings, "iam1_") {
		t.Error("CRD/catalog projection storage keys leaked into native RBAC")
	}
}

func TestRenderClusterAccessRBACRejectsAmbiguousOrCrossBoundaryInput(t *testing.T) {
	confirmed := iam.ClusterAccessGrant{ID: "grant-1", OrgID: "org:1", ClusterID: "cluster-1", TeamID: "team-1", Profile: iam.ClusterAccessAdmin, State: iam.GrantConfirmed}
	for _, tc := range []struct {
		name   string
		grants []iam.ClusterAccessGrant
	}{
		{name: "cross org", grants: []iam.ClusterAccessGrant{withGrantOrg(confirmed, "org:2")}},
		{name: "wrong cluster", grants: []iam.ClusterAccessGrant{withGrantCluster(confirmed, "cluster-2")}},
		{name: "retired team", grants: []iam.ClusterAccessGrant{withGrantTeam(confirmed, "missing")}},
		{name: "unknown profile", grants: []iam.ClusterAccessGrant{withGrantProfile(confirmed, "custom")}},
		{name: "duplicate confirmed team", grants: []iam.ClusterAccessGrant{confirmed, withGrantID(confirmed, "grant-2")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := RenderClusterAccessRBAC("acme", "cluster-1", semanticNativeTeams(), tc.grants); err == nil {
				t.Fatal("invalid native grant input was accepted")
			}
		})
	}
}

func withGrantOrg(grant iam.ClusterAccessGrant, value string) iam.ClusterAccessGrant {
	grant.OrgID = value
	return grant
}
func withGrantCluster(grant iam.ClusterAccessGrant, value string) iam.ClusterAccessGrant {
	grant.ClusterID = value
	return grant
}
func withGrantTeam(grant iam.ClusterAccessGrant, value string) iam.ClusterAccessGrant {
	grant.TeamID = value
	return grant
}
func withGrantProfile(grant iam.ClusterAccessGrant, value iam.ClusterAccessProfile) iam.ClusterAccessGrant {
	grant.Profile = value
	return grant
}
func withGrantID(grant iam.ClusterAccessGrant, value string) iam.ClusterAccessGrant {
	grant.ID = value
	return grant
}
