package authz

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestCanonicalActionRegistryValidAndDeterministic(t *testing.T) {
	registry := CanonicalActionRegistry()
	if err := registry.Validate(); err != nil {
		t.Fatalf("canonical registry is invalid: %v", err)
	}
	actions := registry.Actions()
	resources := registry.Resources()
	if len(actions) != 71 {
		t.Fatalf("action count = %d, want the reviewed 71-action W1 baseline", len(actions))
	}
	if len(resources) != 19 {
		t.Fatalf("resource count = %d, want 19", len(resources))
	}
	if !slices.IsSortedFunc(actions, func(left, right ActionSpec) int { return strings.Compare(left.ID, right.ID) }) {
		t.Fatal("actions are not returned in stable order")
	}
	if !slices.IsSortedFunc(resources, func(left, right ResourceSpec) int { return strings.Compare(left.Kind, right.Kind) }) {
		t.Fatal("resources are not returned in stable order")
	}

	actions[0].ID = "mutated"
	actions[0].Resources[0] = "mutated"
	resources[0].Kind = "mutated"
	if CanonicalActionRegistry().Actions()[0].ID == "mutated" || CanonicalActionRegistry().Resources()[0].Kind == "mutated" {
		t.Fatal("registry accessors exposed mutable canonical storage")
	}

	read, ok := registry.LookupAction("catalog.items.read")
	if !ok || read.Class != ActionClassIdentity || read.Sensitive || read.HighRisk {
		t.Fatalf("catalog read metadata = %+v, %t", read, ok)
	}
	publish, ok := registry.LookupAction("catalog.items.publish")
	if !ok || publish.Class != ActionClassPublication || !publish.HighRisk {
		t.Fatalf("catalog publication metadata = %+v, %t", publish, ok)
	}
	for _, actionID := range []string{
		"organization.admin",
		"iam.apply",
		"catalog.resource_policies.apply",
		"templates.resource_policies.apply",
		"clusters.kubectl",
		"clusters.access_grants.confirm",
		"clusters.access_grants.manage",
	} {
		action, found := registry.LookupAction(actionID)
		if !found || !action.Sensitive || !action.HighRisk {
			t.Errorf("%s must be sensitive and high-risk: %+v, %t", actionID, action, found)
		}
	}
}

func TestResourceTargetManageSupportsOrganizationCreateScope(t *testing.T) {
	registry := CanonicalActionRegistry()
	action, ok := registry.LookupAction("resource_targets.manage")
	if !ok || !action.Sensitive || !action.HighRisk {
		t.Fatalf("resource target manage metadata = %+v, %t", action, ok)
	}
	if !reflect.DeepEqual(action.Resources, []string{"organization", "resource_target"}) {
		t.Fatalf("resource target manage resources = %v, want organization and resource_target", action.Resources)
	}
	relation, err := registry.IdentityRelation("resource_targets.manage", "organization")
	if err != nil || relation != "resource_targets_manage" {
		t.Fatalf("organization resource target manage relation = %q, %v", relation, err)
	}
}

func TestApprovedOrganizationWholeTypeActionScopes(t *testing.T) {
	registry := CanonicalActionRegistry()
	for _, test := range []struct {
		actionID string
		resource string
		relation string
	}{
		{actionID: "resource_instances.create", resource: "resource_target", relation: "resource_instances_create"},
		{actionID: "policies.packs.read", resource: "policy_pack", relation: "policies_packs_read"},
		{actionID: "policies.packs.manage", resource: "policy_pack", relation: "policies_packs_manage"},
		{actionID: "fleet.cluster_sets.manage", resource: "cluster_set", relation: "fleet_cluster_sets_manage"},
		{actionID: "fleet.rollouts.manage", resource: "rollout", relation: "fleet_rollouts_manage"},
		{actionID: "zones.zones.manage", resource: "tenant_zone", relation: "zones_zones_manage"},
		{actionID: "notifications.endpoints.manage", resource: "notification_endpoint", relation: "notifications_endpoints_manage"},
		{actionID: "secret_stores.read", resource: "secret_store", relation: "secret_stores_read"},
		{actionID: "secret_stores.manage", resource: "secret_store", relation: "secret_stores_manage"},
		{actionID: "audit.events.read", resource: "audit_event", relation: "audit_events_read"},
		{actionID: "audit.events.export", resource: "audit_event", relation: "audit_events_export"},
	} {
		t.Run(test.actionID, func(t *testing.T) {
			action, ok := registry.LookupAction(test.actionID)
			if !ok || !slices.Contains(action.Resources, "organization") || !slices.Contains(action.Resources, test.resource) {
				t.Fatalf("action resources = %v, %t; want organization and %s", action.Resources, ok, test.resource)
			}
			relation, err := registry.IdentityRelation(test.actionID, "organization")
			if err != nil || relation != test.relation {
				t.Fatalf("organization relation = %q, %v; want %q", relation, err, test.relation)
			}
		})
	}
}

func TestCanonicalClusterActionSpellings(t *testing.T) {
	registry := CanonicalActionRegistry()
	for _, actionID := range []string{"clusters.register", "clusters.kubectl"} {
		if _, ok := registry.LookupAction(actionID); !ok {
			t.Errorf("parent-canonical action %s is missing", actionID)
		}
	}
	for _, legacy := range []string{"clusters.clusters.register", "clusters.clusters.kubectl"} {
		if _, ok := registry.LookupAction(legacy); ok {
			t.Errorf("duplicate/noncanonical cluster action %s must not exist", legacy)
		}
	}
	register, _ := registry.LookupAction("clusters.register")
	if !reflect.DeepEqual(register.Resources, []string{"organization"}) {
		t.Fatalf("clusters.register resources = %v", register.Resources)
	}
	kubectl, _ := registry.LookupAction("clusters.kubectl")
	if !kubectl.Sensitive || !kubectl.HighRisk || !reflect.DeepEqual(kubectl.Resources, []string{"cluster"}) {
		t.Fatalf("clusters.kubectl metadata = %+v", kubectl)
	}
}

func TestCanonicalRegistryResourceMetadata(t *testing.T) {
	registry := CanonicalActionRegistry()
	catalog, ok := registry.LookupResource("catalog_item")
	if !ok || catalog.OpenFGAType != "catalog_item" || !catalog.WholeType {
		t.Fatalf("catalog resource = %+v, %t", catalog, ok)
	}
	template, ok := registry.LookupResource("template")
	if !ok || template.OpenFGAType != "catalog_item" {
		t.Fatalf("template resource = %+v, %t", template, ok)
	}
	if !reflect.DeepEqual(catalog.Parents, template.Parents) {
		t.Fatalf("catalog/template parent aliases differ: %+v / %+v", catalog.Parents, template.Parents)
	}
	if len(catalog.Selectors) != 6 {
		t.Fatalf("catalog selector capabilities = %+v, want six allowlisted fields", catalog.Selectors)
	}
	for _, field := range []string{"source", "sourceId", "capabilityRef", "clusterId", "category", "trustTier"} {
		if !slices.ContainsFunc(catalog.Selectors, func(capability SelectorCapability) bool { return capability.Field == field }) {
			t.Errorf("catalog selector %s is missing", field)
		}
	}
	for _, field := range []string{"labels", "cel", "condition"} {
		if slices.ContainsFunc(catalog.Selectors, func(capability SelectorCapability) bool { return capability.Field == field }) {
			t.Errorf("arbitrary selector %s must not be registered", field)
		}
	}
	instance, ok := registry.LookupResource("resource_instance")
	if !ok || len(instance.Parents) != 1 || instance.Parents[0].Kind != "cluster" {
		t.Fatalf("resource instance parents = %+v, %t", instance.Parents, ok)
	}
	create, ok := registry.LookupAction("resource_instances.create")
	if !ok || !reflect.DeepEqual(create.Resources, []string{"organization", "cluster", "resource_instance", "resource_target"}) {
		t.Fatalf("create applicability = %+v, %t", create, ok)
	}
}

func TestCanonicalRegistryApprovedDomainCoverage(t *testing.T) {
	registry := CanonicalActionRegistry()
	for _, resourceKind := range []string{"audit_event", "notification_endpoint", "secret_store", "addon"} {
		resource, ok := registry.LookupResource(resourceKind)
		if !ok || resource.OpenFGAType != resourceKind || !resource.WholeType || len(resource.Parents) != 1 || resource.Parents[0].Kind != "organization" || resource.Parents[0].Purpose != ParentEdgeStructural {
			t.Errorf("approved resource %s = %+v, %t", resourceKind, resource, ok)
		}
	}
	addon, _ := registry.LookupResource("addon")
	if len(addon.Selectors) != 2 || addon.Selectors[0].Field != "clusterId" || addon.Selectors[1].Field != "sourceId" {
		t.Fatalf("addon selectors = %+v", addon.Selectors)
	}

	for _, test := range []struct {
		actionID     string
		resource     string
		organization bool
		sensitive    bool
	}{
		{actionID: "audit.events.read", resource: "audit_event", organization: true},
		{actionID: "audit.events.export", resource: "audit_event", organization: true, sensitive: true},
		{actionID: "organization.members.manage", resource: "organization", sensitive: true},
		{actionID: "organization.teams.manage", resource: "organization", sensitive: true},
		{actionID: "organization.identity.manage", resource: "organization", sensitive: true},
		{actionID: "verification.suites.read", resource: "organization"},
		{actionID: "verification.suites.manage", resource: "organization", sensitive: true},
		{actionID: "notifications.endpoints.read", resource: "notification_endpoint"},
		{actionID: "notifications.endpoints.manage", resource: "notification_endpoint", organization: true},
		{actionID: "secret_stores.read", resource: "secret_store", organization: true},
		{actionID: "secret_stores.manage", resource: "secret_store", organization: true, sensitive: true},
		{actionID: "clusters.feature_flags.read", resource: "cluster"},
		{actionID: "clusters.feature_flags.manage", resource: "cluster", sensitive: true},
		{actionID: "addons.addons.read", resource: "addon"},
		{actionID: "addons.addons.manage", resource: "addon", sensitive: true},
		{actionID: "addons.addons.adopt", resource: "cluster", sensitive: true},
	} {
		action, ok := registry.LookupAction(test.actionID)
		resources := []string{test.resource}
		if test.organization {
			resources = []string{"organization", test.resource}
		}
		if !ok || action.Class != ActionClassIdentity || !reflect.DeepEqual(action.Resources, resources) || action.Sensitive != test.sensitive || action.HighRisk != test.sensitive {
			t.Errorf("approved action %s = %+v, %t", test.actionID, action, ok)
		}
	}
	for _, forbidden := range []string{"catalog.items.manage", "audit.events.ingest"} {
		if _, ok := registry.LookupAction(forbidden); ok {
			t.Errorf("unapproved action %s must not be registered", forbidden)
		}
	}
	for _, resourceKind := range []string{"member", "team", "identity_client", "identity_provider", "verification_suite"} {
		if _, ok := registry.LookupResource(resourceKind); ok {
			t.Errorf("unapproved administration resource %s must not be registered", resourceKind)
		}
	}
}

func TestExpandCanonicalActionsBoundedByResourceAndClass(t *testing.T) {
	registry := CanonicalActionRegistry()
	tests := []struct {
		name         string
		pattern      string
		resourceKind string
		class        ActionClass
		want         []string
	}{
		{name: "exact", pattern: "catalog.items.read", resourceKind: "catalog_item", class: ActionClassIdentity, want: []string{"catalog.items.read"}},
		{name: "prefix", pattern: "catalog.items.*", resourceKind: "catalog_item", class: ActionClassIdentity, want: []string{"catalog.items.pin", "catalog.items.read", "catalog.items.use"}},
		{name: "all", pattern: "*", resourceKind: "catalog_item", class: ActionClassIdentity, want: []string{"catalog.items.pin", "catalog.items.read", "catalog.items.use"}},
		{name: "template all", pattern: "*", resourceKind: "template", class: ActionClassIdentity, want: []string{"templates.runs.create", "templates.templates.read"}},
		{name: "publication only", pattern: "*", resourceKind: "template", class: ActionClassPublication, want: []string{"templates.templates.publish"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := registry.ExpandActions(test.pattern, test.resourceKind, test.class)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("expansion = %v, want %v", got, test.want)
			}
		})
	}
}

func TestExpandCanonicalActionsRejectsMalformedUnknownAndCrossResourceInput(t *testing.T) {
	registry := CanonicalActionRegistry()
	patterns := []string{"", ".", "catalog..read", "catalog.*.read", "**", "catalog.items.**", "catalog.items.*.read", "catalog.items.read.*"}
	for _, pattern := range patterns {
		if got, err := registry.ExpandActions(pattern, "catalog_item", ActionClassIdentity); err == nil {
			t.Errorf("pattern %q unexpectedly expanded to %v", pattern, got)
		}
	}
	for _, pattern := range []string{"catalog.items.publish", "templates.templates.publish", "crd.acme.widgets.read", "templates.templates.read"} {
		if got, err := registry.ExpandActions(pattern, "catalog_item", ActionClassIdentity); err == nil {
			t.Errorf("inapplicable/non-identity action %q unexpectedly expanded to %v", pattern, got)
		}
	}
	if got, err := registry.ExpandActions("catalog.items.*", "unknown", ActionClassIdentity); err == nil {
		t.Errorf("unknown resource expanded to %v", got)
	}
	if got, err := registry.ExpandActions("catalog.items.*", "catalog_item", ActionClass("dynamic")); err == nil {
		t.Errorf("unknown class expanded to %v", got)
	}
	if got, err := registry.ExpandActions("templates.*", "catalog_item", ActionClassIdentity); err == nil {
		t.Errorf("empty bounded expansion should fail, got %v", got)
	}
}

func TestCanonicalIdentityRelation(t *testing.T) {
	relation, err := CanonicalActionRegistry().IdentityRelation("catalog.items.read", "catalog_item")
	if err != nil || relation != "catalog_items_read" {
		t.Fatalf("relation = %q, %v", relation, err)
	}
	if _, err := CanonicalActionRegistry().IdentityRelation("catalog.items.publish", "catalog_item"); err == nil {
		t.Fatal("publication action must not resolve as an identity relation")
	}
	if _, err := CanonicalActionRegistry().IdentityRelation("templates.templates.read", "catalog_item"); err == nil {
		t.Fatal("template action must not apply to the catalog_item logical kind")
	}
}

func TestCanonicalSubjectAndResourceValidation(t *testing.T) {
	subject := Subject{OrgID: "org:acme", UserID: "user-123"}
	if got, err := subject.OpenFGAUser(); err != nil || got != "user:user-123" {
		t.Fatalf("subject = %q, %v", got, err)
	}
	for _, subject := range []Subject{
		{},
		{OrgID: "acme", UserID: "user-123"},
		{OrgID: "organization:acme", UserID: "user-123"},
		{OrgID: "org:acme", UserID: "user:user-123"},
		{OrgID: "org:acme", UserID: "user 123"},
	} {
		if got, err := subject.OpenFGAUser(); err == nil {
			t.Errorf("invalid subject %+v resolved to %q", subject, got)
		}
	}

	resource := ResourceRef{OrgID: "org:acme", Kind: "template", ID: "payments/api"}
	if got, err := resource.OpenFGAObject(); err != nil || got != "catalog_item:payments/api" {
		t.Fatalf("resource = %q, %v", got, err)
	}
	for _, resource := range []ResourceRef{
		{},
		{OrgID: "acme", Kind: "catalog_item", ID: "item"},
		{OrgID: "org:acme", Kind: "unknown", ID: "item"},
		{OrgID: "org:acme", Kind: "organization", ID: "other"},
		{OrgID: "org:acme", Kind: "catalog_item", ID: "catalog_item:item"},
		{OrgID: "org:acme", Kind: "catalog_item", ID: "irn:inari:catalog:acme:catalog_item/item"},
		{OrgID: "org:acme", Kind: "catalog_item", ID: "*"},
		{OrgID: "org:acme", Kind: "catalog_item", ID: "item#other"},
		{OrgID: "org:acme", Kind: "catalog_item", ID: "item other"},
	} {
		if got, err := resource.OpenFGAObject(); err == nil {
			t.Errorf("invalid resource %+v resolved to %q", resource, got)
		}
	}

	resource.ID = strings.Repeat("a", 512)
	if _, err := resource.OpenFGAObject(); err != nil {
		t.Fatalf("512-byte canonical ID was rejected: %v", err)
	}
	resource.ID += "a"
	if _, err := resource.OpenFGAObject(); err == nil {
		t.Fatal("513-byte canonical ID unexpectedly passed validation")
	}
}

func TestPublicationEdgeValidation(t *testing.T) {
	resource := ResourceRef{OrgID: "org:acme", Kind: "template", ID: "payments"}
	for _, parent := range []ResourceRef{
		{OrgID: "org:acme", Kind: "organization", ID: "acme"},
		{OrgID: "org:acme", Kind: "cluster", ID: "cluster-1"},
	} {
		edge := PublicationEdge{Resource: resource, Parent: parent}
		if err := edge.Validate(); err != nil {
			t.Fatalf("valid %s publication: %v", parent.Kind, err)
		}
		tuple, err := edge.Tuple()
		if err != nil {
			t.Fatal(err)
		}
		parentObject, _ := parent.OpenFGAObject()
		if tuple.Relation != RelationParent || tuple.Object != "catalog_item:payments" || tuple.User != parentObject {
			t.Errorf("publication tuple = %+v", tuple)
		}
	}

	for _, edge := range []PublicationEdge{
		{Resource: resource, Parent: ResourceRef{OrgID: "org:other", Kind: "cluster", ID: "cluster-1"}},
		{Resource: resource, Parent: ResourceRef{OrgID: "org:acme", Kind: "organization", ID: "other"}},
		{Resource: resource, Parent: ResourceRef{OrgID: "org:acme", Kind: "resource_target", ID: "target"}},
		{Resource: ResourceRef{OrgID: "org:acme", Kind: "resource_instance", ID: "instance"}, Parent: ResourceRef{OrgID: "org:acme", Kind: "cluster", ID: "cluster-1"}},
	} {
		if err := edge.Validate(); err == nil {
			t.Errorf("invalid publication edge passed: %+v", edge)
		}
	}
}

func TestActionRegistryValidationRejectsUnsafeDefinitions(t *testing.T) {
	validResource := ResourceSpec{Kind: "organization", OpenFGAType: "organization", WholeType: true}
	tests := []struct {
		name     string
		registry Registry
		want     string
	}{
		{
			name: "relation collision",
			registry: Registry{resources: []ResourceSpec{validResource}, actions: []ActionSpec{
				{ID: "catalog.items.read", Class: ActionClassIdentity, Resources: []string{"organization"}},
				{ID: "catalog_items.read", Class: ActionClassIdentity, Resources: []string{"organization"}},
			}},
			want: "collision",
		},
		{
			name: "organization root relation collision",
			registry: Registry{resources: []ResourceSpec{
				validResource,
				{Kind: "catalog_item", OpenFGAType: "catalog_item"},
				{Kind: "template", OpenFGAType: "template"},
			}, actions: []ActionSpec{
				identityAction("catalog.items.read", "Read catalog", "Read catalog", "catalog_item"),
				identityAction("catalog_items.read", "Read templates", "Read templates", "template"),
			}},
			want: "collision",
		},
		{
			name: "generated allow relation collision",
			registry: Registry{resources: []ResourceSpec{validResource}, actions: []ActionSpec{
				identityAction("catalog.items.read", "Read catalog", "Read catalog", "organization"),
				identityAction("allow_catalog.items.read", "Allow catalog read", "Allow catalog read", "organization"),
			}},
			want: "collision",
		},
		{
			name: "generated deny relation collision",
			registry: Registry{resources: []ResourceSpec{validResource}, actions: []ActionSpec{
				identityAction("catalog.items.read", "Read catalog", "Read catalog", "organization"),
				identityAction("deny_catalog.items.read", "Deny catalog read", "Deny catalog read", "organization"),
			}},
			want: "collision",
		},
		{
			name: "unknown action resource",
			registry: Registry{resources: []ResourceSpec{validResource}, actions: []ActionSpec{
				{ID: "catalog.items.read", Class: ActionClassIdentity, Resources: []string{"missing"}},
			}},
			want: "unknown resource",
		},
		{
			name: "parent cycle",
			registry: Registry{resources: []ResourceSpec{
				{Kind: "a", OpenFGAType: "a", Parents: []ParentSpec{{Kind: "b", Purpose: ParentEdgeStructural}}},
				{Kind: "b", OpenFGAType: "b", Parents: []ParentSpec{{Kind: "a", Purpose: ParentEdgeStructural}}},
			}},
			want: "cycle",
		},
		{
			name: "alias parent mismatch",
			registry: Registry{resources: []ResourceSpec{
				{Kind: "catalog_item", OpenFGAType: "catalog_item", Parents: []ParentSpec{{Kind: "organization", Purpose: ParentEdgePublication}}},
				{Kind: "template", OpenFGAType: "catalog_item"},
				validResource,
			}},
			want: "alias",
		},
		{
			name: "unknown selector",
			registry: Registry{resources: []ResourceSpec{
				{Kind: "organization", OpenFGAType: "organization", Selectors: []SelectorCapability{{Field: "labels", Kind: SelectorValueString}}},
			}},
			want: "selector",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := test.registry.Validate()
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), test.want) {
				t.Fatalf("Validate() error = %v, want containing %q", err, test.want)
			}
		})
	}
}
