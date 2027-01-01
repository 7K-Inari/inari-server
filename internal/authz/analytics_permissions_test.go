package authz

import "testing"

func TestAnalyticsPermissionContract(t *testing.T) {
	permissions := []string{
		"analytics.read",
		"analytics.rice.draft",
		"analytics.rice.finalize",
	}
	catalog := make(map[string]bool)
	for _, permission := range PermissionCatalog() {
		catalog[permission.Slug] = true
	}
	registry := CanonicalActionRegistry()
	for _, permission := range permissions {
		if !catalog[permission] {
			t.Errorf("permission catalog is missing %q", permission)
		}
		action, ok := registry.LookupAction(permission)
		if !ok {
			t.Errorf("canonical action registry is missing %q", permission)
			continue
		}
		if action.Class != ActionClassIdentity || len(action.Resources) != 1 || action.Resources[0] != "organization" {
			t.Errorf("analytics action %q has unexpected scope: %+v", permission, action)
		}
	}

	operator := BuiltinRolePermissions(BuiltinRoleOperator)
	admin := BuiltinRolePermissions(BuiltinRoleAdmin)
	editor := BuiltinRolePermissions(BuiltinRoleEditor)
	viewer := BuiltinRolePermissions(BuiltinRoleViewer)
	assertGrants := func(role string, grants []string, permission string, want bool) {
		t.Helper()
		found := false
		for _, grant := range grants {
			found = found || grant == permission
		}
		if found != want {
			t.Errorf("role %s grant %q = %t, want %t", role, permission, found, want)
		}
	}
	for _, permission := range []string{"analytics.read", "analytics.rice.draft"} {
		assertGrants(BuiltinRoleOperator, operator, permission, true)
		assertGrants(BuiltinRoleAdmin, admin, permission, true)
	}
	assertGrants(BuiltinRoleOperator, operator, "analytics.rice.finalize", false)
	assertGrants(BuiltinRoleAdmin, admin, "analytics.rice.finalize", true)
	for role, grants := range map[string][]string{BuiltinRoleEditor: editor, BuiltinRoleViewer: viewer} {
		for _, permission := range permissions {
			assertGrants(role, grants, permission, false)
		}
	}
}
