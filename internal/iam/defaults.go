package iam

import "fmt"

type defaultStatementGroup struct {
	kind    string
	actions []string
}

func statementGroup(kind string, actions ...string) defaultStatementGroup {
	return defaultStatementGroup{kind: kind, actions: append([]string(nil), actions...)}
}

type defaultBuilder struct {
	orgID       string
	orgResource string
}

func newDefaultBuilder(orgID string) (*defaultBuilder, error) {
	organizationToken, err := organizationToken(orgID)
	if err != nil {
		return nil, err
	}
	organization, err := NewIRN(orgID, "organization", organizationToken)
	if err != nil {
		return nil, err
	}
	return &defaultBuilder{orgID: orgID, orgResource: organization.String()}, nil
}

func (b *defaultBuilder) policy(name string, groups ...defaultStatementGroup) Policy {
	policy := Policy{DocumentMeta: DocumentMeta{OrgID: b.orgID, Name: name, DisplayName: name}}
	for _, group := range groups {
		resource := b.orgResource
		if group.kind != "organization" {
			resource = NewWholeTypeIRN(b.orgID, group.kind)
		}
		policy.Statements = append(policy.Statements, Statement{
			Sid:       group.kind + "-allow",
			Effect:    EffectAllow,
			Actions:   append([]string(nil), group.actions...),
			Resources: []string{resource},
		})
	}
	return policy
}

// NewWholeTypeIRN constructs a canonical whole-type IRN. Invalid input returns
// an empty string; DefaultDefinitions validates every generated document.
func NewWholeTypeIRN(orgID, kind string) string {
	irn, err := NewIRN(orgID, kind, "*")
	if err != nil {
		return ""
	}
	return irn.String()
}

// DefaultDefinitions returns independent resource-oriented IAM defaults.
func DefaultDefinitions(orgID string) (DefaultLibrary, error) {
	builder, err := newDefaultBuilder(orgID)
	if err != nil {
		return DefaultLibrary{}, err
	}
	policies := []Policy{
		builder.policy("organization-read", statementGroup("organization", "organization.read")),
		builder.policy("organization-admin", statementGroup("organization", "organization.settings.write", "organization.admin")),
		builder.policy("iam-self-read", statementGroup("organization", "iam.self.read")),
		builder.policy("iam-read", statementGroup("organization", "iam.read")),
		builder.policy("iam-admin", statementGroup("organization", "iam.apply")),
		builder.policy("catalog-read", statementGroup("catalog_item", "catalog.items.read")),
		builder.policy("catalog-admin",
			statementGroup("organization", "catalog.sources.manage", "catalog.resource_policies.apply"),
			statementGroup("catalog_item", "catalog.items.pin")),
		builder.policy("template-read", statementGroup("template", "templates.templates.read")),
		builder.policy("template-consume",
			statementGroup("template", "templates.runs.create"),
			statementGroup("scaffold_run", "templates.runs.read", "templates.runs.cancel", "templates.runs.retry")),
		builder.policy("template-admin", statementGroup("organization", "templates.sources.manage", "templates.resource_policies.apply")),
		builder.policy("cluster-read", statementGroup("cluster", "clusters.clusters.read")),
		builder.policy("cluster-operate",
			statementGroup("organization", "clusters.register"),
			statementGroup("cluster", "clusters.clusters.cordon", "clusters.clusters.decommission")),
		builder.policy("cluster-kubectl", statementGroup("cluster", "clusters.kubectl")),
		builder.policy("cluster-access-admin", statementGroup("cluster", "clusters.access_grants.review", "clusters.access_grants.confirm", "clusters.access_grants.manage")),
		builder.policy("resource-instance-read", statementGroup("resource_instance", "resource_instances.read")),
		builder.policy("resource-instance-deploy",
			statementGroup("catalog_item", "catalog.items.use"),
			statementGroup("resource_instance", "resource_instances.create", "resource_instances.update", "resource_instances.rollback", "resource_instances.delete"),
			statementGroup("cluster", "resource_instances.create"),
			statementGroup("resource_target", "resource_instances.create")),
		builder.policy("resource-target-read", statementGroup("resource_target", "resource_targets.read")),
		builder.policy("resource-target-use", statementGroup("resource_target", "resource_targets.use")),
		builder.policy("resource-target-admin", statementGroup("resource_target", "resource_targets.manage")),
		builder.policy("cloud-account-admin",
			statementGroup("organization", "cloud_accounts.register"),
			statementGroup("cloud_account", "cloud_accounts.read", "cloud_accounts.manage")),
		builder.policy("fleet-admin",
			statementGroup("cluster_set", "fleet.cluster_sets.read", "fleet.cluster_sets.manage"),
			statementGroup("rollout", "fleet.rollouts.read", "fleet.rollouts.manage"),
			statementGroup("drift_event", "fleet.drift.read")),
		builder.policy("extension-use", statementGroup("extension", "extensions.extensions.read", "extensions.extensions.invoke")),
		builder.policy("extension-admin",
			statementGroup("organization", "extensions.extensions.register"),
			statementGroup("extension", "extensions.extensions.manage")),
		builder.policy("approvals-admin",
			statementGroup("organization", "approvals.policies.manage"),
			statementGroup("approval_request", "approvals.requests.read", "approvals.requests.decide")),
		builder.policy("policy-pack-admin", statementGroup("policy_pack", "policies.packs.read", "policies.packs.manage")),
		builder.policy("tenant-zone-admin", statementGroup("tenant_zone", "zones.zones.read", "zones.zones.manage")),
		builder.policy("audit-admin", statementGroup("audit_event", "audit.events.read", "audit.events.export")),
		builder.policy("tenancy-admin", statementGroup("organization", "organization.members.manage", "organization.teams.manage", "organization.identity.manage")),
		builder.policy("notification-admin", statementGroup("notification_endpoint", "notifications.endpoints.read", "notifications.endpoints.manage")),
		builder.policy("secret-store-admin", statementGroup("secret_store", "secret_stores.read", "secret_stores.manage")),
		builder.policy("cluster-feature-flag-admin", statementGroup("cluster", "clusters.feature_flags.read", "clusters.feature_flags.manage")),
		builder.policy("addon-admin",
			statementGroup("addon", "addons.addons.read", "addons.addons.manage"),
			statementGroup("cluster", "addons.addons.adopt")),
		builder.policy("verification-admin", statementGroup("organization", "verification.suites.read", "verification.suites.manage")),
		builder.policy("analytics-read", statementGroup("organization", "analytics.read")),
		builder.policy("rice-draft", statementGroup("organization", "analytics.rice.draft")),
		builder.policy("rice-finalize", statementGroup("organization", "analytics.rice.finalize")),
	}
	policyNames := make([]string, 0, len(policies))
	for _, policy := range policies {
		policyNames = append(policyNames, policy.Name)
	}
	operatorRefs := []string{
		"organization-read", "iam-read", "catalog-read", "catalog-admin", "template-read", "template-consume", "template-admin",
		"analytics-read", "rice-draft",
		"cluster-read", "cluster-operate", "cluster-kubectl", "cluster-access-admin", "resource-instance-read", "resource-instance-deploy",
		"resource-target-read", "resource-target-use", "resource-target-admin", "cloud-account-admin", "fleet-admin", "extension-use", "extension-admin", "approvals-admin",
	}
	operatorRefs = append(operatorRefs,
		"policy-pack-admin", "tenant-zone-admin", "audit-admin", "notification-admin", "secret-store-admin", "cluster-feature-flag-admin", "addon-admin", "verification-admin")
	roles := []Role{
		{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "admin", DisplayName: "Org Admin", Description: "Full organization administration"}, PolicyRefs: append([]string(nil), policyNames...)},
		{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "operator", DisplayName: "Platform Engineer", Description: "Operate organization infrastructure and workloads"}, PolicyRefs: append([]string(nil), operatorRefs...)},
		{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "editor", DisplayName: "Developer", Description: "Develop and deploy organization workloads"}, PolicyRefs: []string{"organization-read", "iam-self-read", "catalog-read", "template-read", "template-consume", "resource-instance-read", "resource-instance-deploy", "extension-use", "approvals-admin"}},
		{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "viewer", DisplayName: "Viewer", Description: "Read organization resources"}, PolicyRefs: []string{"organization-read", "iam-self-read", "catalog-read", "template-read", "cluster-read", "resource-instance-read", "resource-target-read"}},
	}
	bindings := []RoleBinding{
		defaultRoleBinding(orgID, "default-admin-org-admins", "admin", "org-admins"),
		defaultRoleBinding(orgID, "default-operator-platform-team", "operator", "platform-team"),
		defaultRoleBinding(orgID, "default-editor-developers", "editor", "developers"),
		defaultRoleBinding(orgID, "default-viewer-viewers", "viewer", "viewers"),
	}
	resourcePolicies := []ResourcePolicy{
		defaultResourcePolicy(orgID, "default-organization-catalog-publication", "catalog_item", "catalog.items.publish"),
		defaultResourcePolicy(orgID, "default-organization-template-publication", "template", "templates.templates.publish"),
	}
	library := DefaultLibrary{
		Policies:         policies,
		Roles:            roles,
		RoleBindings:     bindings,
		ResourcePolicies: resourcePolicies,
		ClusterGrantProposals: []ClusterGrantProposal{
			{Team: "org-admins", Profile: ClusterAccessAdmin},
			{Team: "platform-team", Profile: ClusterAccessOperator},
			{Team: "developers", Profile: ClusterAccessEditor},
			{Team: "viewers", Profile: ClusterAccessViewer},
		},
	}
	for _, policy := range library.Policies {
		if err := ValidatePolicy(policy); err != nil {
			return DefaultLibrary{}, fmt.Errorf("default Policy %s: %w", policy.Name, err)
		}
	}
	for _, role := range library.Roles {
		if err := ValidateRole(role); err != nil {
			return DefaultLibrary{}, fmt.Errorf("default Role %s: %w", role.Name, err)
		}
	}
	for _, binding := range library.RoleBindings {
		if err := ValidateRoleBinding(binding); err != nil {
			return DefaultLibrary{}, fmt.Errorf("default RoleBinding %s: %w", binding.Name, err)
		}
	}
	for _, policy := range library.ResourcePolicies {
		if err := ValidateResourcePolicy(policy); err != nil {
			return DefaultLibrary{}, fmt.Errorf("default ResourcePolicy %s: %w", policy.Name, err)
		}
	}
	return library, nil
}

func defaultRoleBinding(orgID, name, role, team string) RoleBinding {
	return RoleBinding{
		DocumentMeta: DocumentMeta{OrgID: orgID, Name: name, DisplayName: name},
		RoleRef:      role,
		Subjects:     []Subject{{Kind: SubjectTeam, Name: team}},
	}
}

func defaultResourcePolicy(orgID, name, kind, action string) ResourcePolicy {
	return ResourcePolicy{
		DocumentMeta: DocumentMeta{OrgID: orgID, Name: name, DisplayName: name},
		Statements: []ResourcePolicyStatement{{
			Sid:       kind + "-publish",
			Effect:    EffectAllow,
			Action:    action,
			Resources: []string{NewWholeTypeIRN(orgID, kind)},
		}},
	}
}
