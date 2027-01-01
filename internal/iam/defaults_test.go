package iam

import (
	"reflect"
	"sort"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func TestDefaultDefinitionsMatchApprovedLibrary(t *testing.T) {
	t.Parallel()
	library, err := DefaultDefinitions("org:org-a")
	if err != nil {
		t.Fatal(err)
	}
	if len(library.Policies) != 36 {
		t.Fatalf("default Policy count = %d, want 36", len(library.Policies))
	}
	wantActions := map[string][]string{
		"organization-read":          {"organization.read"},
		"organization-admin":         {"organization.settings.write", "organization.admin"},
		"iam-self-read":              {"iam.self.read"},
		"iam-read":                   {"iam.read"},
		"iam-admin":                  {"iam.apply"},
		"catalog-read":               {"catalog.items.read"},
		"catalog-admin":              {"catalog.sources.manage", "catalog.resource_policies.apply", "catalog.items.pin"},
		"template-read":              {"templates.templates.read"},
		"template-consume":           {"templates.runs.create", "templates.runs.read", "templates.runs.cancel", "templates.runs.retry"},
		"template-admin":             {"templates.sources.manage", "templates.resource_policies.apply"},
		"cluster-read":               {"clusters.clusters.read"},
		"cluster-operate":            {"clusters.register", "clusters.clusters.cordon", "clusters.clusters.decommission"},
		"cluster-kubectl":            {"clusters.kubectl"},
		"cluster-access-admin":       {"clusters.access_grants.review", "clusters.access_grants.confirm", "clusters.access_grants.manage"},
		"resource-instance-read":     {"resource_instances.read"},
		"resource-instance-deploy":   {"catalog.items.use", "resource_instances.create", "resource_instances.update", "resource_instances.rollback", "resource_instances.delete"},
		"resource-target-read":       {"resource_targets.read"},
		"resource-target-use":        {"resource_targets.use"},
		"resource-target-admin":      {"resource_targets.manage"},
		"cloud-account-admin":        {"cloud_accounts.register", "cloud_accounts.read", "cloud_accounts.manage"},
		"fleet-admin":                {"fleet.cluster_sets.read", "fleet.cluster_sets.manage", "fleet.rollouts.read", "fleet.rollouts.manage", "fleet.drift.read"},
		"extension-use":              {"extensions.extensions.read", "extensions.extensions.invoke"},
		"extension-admin":            {"extensions.extensions.register", "extensions.extensions.manage"},
		"approvals-admin":            {"approvals.policies.manage", "approvals.requests.read", "approvals.requests.decide"},
		"policy-pack-admin":          {"policies.packs.read", "policies.packs.manage"},
		"tenant-zone-admin":          {"zones.zones.read", "zones.zones.manage"},
		"audit-admin":                {"audit.events.read", "audit.events.export"},
		"tenancy-admin":              {"organization.members.manage", "organization.teams.manage", "organization.identity.manage"},
		"notification-admin":         {"notifications.endpoints.read", "notifications.endpoints.manage"},
		"secret-store-admin":         {"secret_stores.read", "secret_stores.manage"},
		"cluster-feature-flag-admin": {"clusters.feature_flags.read", "clusters.feature_flags.manage"},
		"addon-admin":                {"addons.addons.read", "addons.addons.manage", "addons.addons.adopt"},
		"verification-admin":         {"verification.suites.read", "verification.suites.manage"},
		"analytics-read":             {"analytics.read"},
		"rice-draft":                 {"analytics.rice.draft"},
		"rice-finalize":              {"analytics.rice.finalize"},
	}
	seenPolicies := map[string]struct{}{}
	for _, policy := range library.Policies {
		if err := ValidatePolicy(policy); err != nil {
			t.Errorf("default %s invalid: %v", policy.Name, err)
		}
		seenPolicies[policy.Name] = struct{}{}
		got := expandDefaultActions(t, policy)
		want := append([]string(nil), wantActions[policy.Name]...)
		sort.Strings(want)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("default %s actions = %v, want %v", policy.Name, got, want)
		}
	}
	if len(seenPolicies) != len(wantActions) {
		t.Fatalf("seen Policies = %d, want %d", len(seenPolicies), len(wantActions))
	}
	for name := range wantActions {
		if _, ok := seenPolicies[name]; !ok {
			t.Errorf("missing default Policy %s", name)
		}
	}

	roles := map[string]Role{}
	for _, role := range library.Roles {
		if err := ValidateRole(role); err != nil {
			t.Errorf("default Role %s invalid: %v", role.Name, err)
		}
		roles[role.Name] = role
	}
	if len(roles) != 4 {
		t.Fatalf("default Roles = %d, want 4", len(roles))
	}
	if got := len(roles["admin"].PolicyRefs); got != 36 {
		t.Errorf("admin policyRefs = %d, want 36", got)
	}
	newPolicies := []string{"policy-pack-admin", "tenant-zone-admin", "audit-admin", "tenancy-admin", "notification-admin", "secret-store-admin", "cluster-feature-flag-admin", "addon-admin", "verification-admin"}
	for _, name := range newPolicies {
		if !containsString(roles["admin"].PolicyRefs, name) {
			t.Errorf("admin missing %s", name)
		}
		if name == "tenancy-admin" {
			if containsString(roles["operator"].PolicyRefs, name) {
				t.Error("operator unexpectedly includes tenancy-admin")
			}
		} else if !containsString(roles["operator"].PolicyRefs, name) {
			t.Errorf("operator missing %s", name)
		}
		if containsString(roles["editor"].PolicyRefs, name) || containsString(roles["viewer"].PolicyRefs, name) {
			t.Errorf("editor/viewer unexpectedly include %s", name)
		}
	}
	for _, name := range []string{"analytics-read", "rice-draft"} {
		for _, role := range []string{"admin", "operator"} {
			if !containsString(roles[role].PolicyRefs, name) {
				t.Errorf("%s missing %s", role, name)
			}
		}
		for _, role := range []string{"editor", "viewer"} {
			if containsString(roles[role].PolicyRefs, name) {
				t.Errorf("%s unexpectedly includes %s", role, name)
			}
		}
	}
	if !containsString(roles["admin"].PolicyRefs, "rice-finalize") || containsString(roles["operator"].PolicyRefs, "rice-finalize") ||
		containsString(roles["editor"].PolicyRefs, "rice-finalize") || containsString(roles["viewer"].PolicyRefs, "rice-finalize") {
		t.Error("rice-finalize must be granted only to the built-in admin role")
	}
	if containsString(roles["operator"].PolicyRefs, "iam-admin") {
		t.Error("operator unexpectedly includes iam-admin")
	}
	for name, team := range map[string]string{"default-admin-org-admins": "org-admins", "default-operator-platform-team": "platform-team", "default-editor-developers": "developers", "default-viewer-viewers": "viewers"} {
		found := false
		for _, binding := range library.RoleBindings {
			if binding.Name == name {
				found = true
				if err := ValidateRoleBinding(binding); err != nil || len(binding.Subjects) != 1 || binding.Subjects[0].Name != team {
					t.Errorf("binding %s = %+v, %v", name, binding, err)
				}
			}
		}
		if !found {
			t.Errorf("missing default RoleBinding %s", name)
		}
	}
	if len(library.RoleBindings) != 4 || len(library.ResourcePolicies) != 2 {
		t.Fatalf("bindings/resource policies = %d/%d", len(library.RoleBindings), len(library.ResourcePolicies))
	}
	for _, policy := range library.ResourcePolicies {
		if err := ValidateResourcePolicy(policy); err != nil {
			t.Errorf("default ResourcePolicy invalid: %v", err)
		}
	}
	wantProposals := []ClusterGrantProposal{{Team: "org-admins", Profile: ClusterAccessAdmin}, {Team: "platform-team", Profile: ClusterAccessOperator}, {Team: "developers", Profile: ClusterAccessEditor}, {Team: "viewers", Profile: ClusterAccessViewer}}
	if !reflect.DeepEqual(library.ClusterGrantProposals, wantProposals) {
		t.Errorf("grant proposals = %+v", library.ClusterGrantProposals)
	}
}

func TestDefaultLibraryCoversEveryIdentityActionExactlyOnce(t *testing.T) {
	t.Parallel()
	library, err := DefaultDefinitions("org:org-a")
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, policy := range library.Policies {
		for _, action := range expandDefaultActions(t, policy) {
			counts[action]++
		}
	}
	for _, action := range authz.CanonicalActionRegistry().Actions() {
		if action.Class == authz.ActionClassIdentity && counts[action.ID] != 1 {
			t.Errorf("identity action %s appears in %d default Policies", action.ID, counts[action.ID])
		}
		if action.Class == authz.ActionClassPublication && counts[action.ID] != 0 {
			t.Errorf("publication action %s leaked into identity defaults", action.ID)
		}
	}
}

func TestDefaultDefinitionsAreDeterministicIndependentAndOrgScoped(t *testing.T) {
	t.Parallel()
	first, err := DefaultDefinitions("org:org-a")
	if err != nil {
		t.Fatal(err)
	}
	second, _ := DefaultDefinitions("org:org-a")
	if !reflect.DeepEqual(first, second) {
		t.Fatal("default definitions are not deterministic")
	}
	first.Policies[0].Statements[0].Actions[0] = "mutated"
	first.Roles[0].PolicyRefs[0] = "mutated"
	fresh, _ := DefaultDefinitions("org:org-a")
	if fresh.Policies[0].Statements[0].Actions[0] == "mutated" || fresh.Roles[0].PolicyRefs[0] == "mutated" {
		t.Fatal("default definitions share mutable storage")
	}
	other, _ := DefaultDefinitions("org:org-b")
	if reflect.DeepEqual(fresh.Policies[0].Statements[0].Resources, other.Policies[0].Statements[0].Resources) {
		t.Fatal("organization IRNs are shared across defaults")
	}
}

func TestDefaultResourceInstanceDeployCoversEveryCreateResourceKind(t *testing.T) {
	t.Parallel()
	library, _ := DefaultDefinitions("org:org-a")
	for _, policy := range library.Policies {
		if policy.Name != "resource-instance-deploy" {
			continue
		}
		kinds := map[string]bool{}
		for _, statement := range policy.Statements {
			if !containsString(statement.Actions, "resource_instances.create") {
				continue
			}
			for _, value := range statement.Resources {
				irn, err := ParseIRN(value)
				if err != nil {
					t.Fatal(err)
				}
				kinds[irn.ResourceType] = true
			}
		}
		for _, kind := range []string{"cluster", "resource_instance", "resource_target"} {
			if !kinds[kind] {
				t.Errorf("resource_instances.create has no %s statement", kind)
			}
		}
		return
	}
	t.Fatal("resource-instance-deploy is missing")
}

func expandDefaultActions(t *testing.T, policy Policy) []string {
	t.Helper()
	seen := map[string]struct{}{}
	for _, statement := range policy.Statements {
		kind := ""
		if statement.ResourceSelector != nil {
			kind = statement.ResourceSelector.ResourceType
		} else if len(statement.Resources) > 0 {
			irn, err := ParseIRN(statement.Resources[0])
			if err != nil {
				t.Fatal(err)
			}
			kind = irn.ResourceType
		}
		for _, pattern := range statement.Actions {
			actions, err := authz.CanonicalActionRegistry().ExpandActions(pattern, kind, authz.ActionClassIdentity)
			if err != nil {
				t.Fatalf("expand %s on %s: %v", pattern, kind, err)
			}
			for _, action := range actions {
				seen[action] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for action := range seen {
		out = append(out, action)
	}
	sort.Strings(out)
	return out
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
