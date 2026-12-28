package iam

import (
	"errors"
	"strings"
	"testing"
)

func validPolicy() Policy {
	return Policy{
		DocumentMeta: DocumentMeta{OrgID: "org:org-a", Name: "catalog-read"},
		Statements: []Statement{{
			Sid: "ReadCatalog", Effect: EffectAllow,
			Actions:   []string{"catalog.items.read"},
			Resources: []string{"irn:inari:catalog:org-a:catalog_item/*"},
		}},
	}
}

func TestValidatePolicyAcceptsRegistryActionsResourcesAndSelectors(t *testing.T) {
	t.Parallel()
	for name, policy := range map[string]Policy{
		"exact": validPolicy(),
		"wildcard": func() Policy {
			p := validPolicy()
			p.Statements[0].Actions = []string{"catalog.items.*"}
			return p
		}(),
		"selector": {
			DocumentMeta: DocumentMeta{OrgID: "org:org-a", Name: "selected-catalog"},
			Statements: []Statement{{
				Sid: "Selected", Effect: EffectDeny, Actions: []string{"catalog.items.read"},
				ResourceSelector: &ResourceSelector{ResourceType: "catalog_item", Source: "discovered", Category: "database", CapabilityRef: &CapabilitySelector{APIGroup: "acme.io", Kind: "Widget"}},
			}},
		},
		"organization": {
			DocumentMeta: DocumentMeta{OrgID: "org:org-a", Name: "organization-read"},
			Statements:   []Statement{{Sid: "Read", Effect: EffectAllow, Actions: []string{"organization.read"}, Resources: []string{"irn:inari:tenancy:org-a:organization/org-a"}}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidatePolicy(policy); err != nil {
				t.Fatalf("ValidatePolicy: %v", err)
			}
		})
	}
}

func TestValidatePolicyRejectsInvalidShapesAndCrossKindAccess(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(*Policy)
		code   string
	}{
		{"missing org", func(p *Policy) { p.OrgID = "" }, "invalid_org"},
		{"bad name", func(p *Policy) { p.Name = "Bad_Name" }, "invalid_name"},
		{"no statements", func(p *Policy) { p.Statements = nil }, "required"},
		{"duplicate sid", func(p *Policy) { p.Statements = append(p.Statements, p.Statements[0]) }, "duplicate"},
		{"bad effect", func(p *Policy) { p.Statements[0].Effect = "maybe" }, "invalid_effect"},
		{"no actions", func(p *Policy) { p.Statements[0].Actions = nil }, "required"},
		{"duplicate actions", func(p *Policy) { p.Statements[0].Actions = []string{"catalog.items.read", "catalog.items.read"} }, "duplicate"},
		{"unknown action", func(p *Policy) { p.Statements[0].Actions = []string{"catalog.items.explode"} }, "unknown_action"},
		{"publication action", func(p *Policy) { p.Statements[0].Actions = []string{"catalog.items.publish"} }, "unknown_action"},
		{"wrong resource action", func(p *Policy) { p.Statements[0].Actions = []string{"templates.templates.read"} }, "unknown_action"},
		{"both selection forms", func(p *Policy) { p.Statements[0].ResourceSelector = &ResourceSelector{ResourceType: "catalog_item"} }, "invalid_selection"},
		{"neither selection form", func(p *Policy) { p.Statements[0].Resources = nil }, "invalid_selection"},
		{"mixed kinds", func(p *Policy) {
			p.Statements[0].Resources = append(p.Statements[0].Resources, "irn:inari:clusters:org-a:cluster/cluster-a")
		}, "mixed_resource_types"},
		{"cross org", func(p *Policy) { p.Statements[0].Resources = []string{"irn:inari:catalog:org-b:catalog_item/item-b"} }, "cross_organization"},
		{"duplicate resources", func(p *Policy) {
			p.Statements[0].Resources = append(p.Statements[0].Resources, p.Statements[0].Resources[0])
		}, "duplicate"},
		{"unknown selector kind", func(p *Policy) {
			p.Statements[0].Resources = nil
			p.Statements[0].ResourceSelector = &ResourceSelector{ResourceType: "unknown"}
		}, "unknown_resource"},
		{"unsupported selector field", func(p *Policy) {
			p.Statements[0].Resources = nil
			p.Statements[0].ResourceSelector = &ResourceSelector{ResourceType: "template", Source: "template"}
		}, "unsupported_selector"},
		{"invalid selector enum", func(p *Policy) {
			p.Statements[0].Resources = nil
			p.Statements[0].ResourceSelector = &ResourceSelector{ResourceType: "catalog_item", Source: "agent-created"}
		}, "invalid_selector"},
		{"incomplete capability", func(p *Policy) {
			p.Statements[0].Resources = nil
			p.Statements[0].ResourceSelector = &ResourceSelector{ResourceType: "catalog_item", CapabilityRef: &CapabilitySelector{APIGroup: "acme.io"}}
		}, "invalid_selector"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			policy := validPolicy()
			test.mutate(&policy)
			err := ValidatePolicy(policy)
			if err == nil || !strings.Contains(err.Error(), test.code) {
				t.Fatalf("error = %v, want code %s", err, test.code)
			}
		})
	}
}

func TestValidateRoleAndRoleBinding(t *testing.T) {
	t.Parallel()
	role := Role{DocumentMeta: DocumentMeta{OrgID: "org:org-a", Name: "developer"}, PolicyRefs: []string{"catalog-read", "template-read"}}
	if err := ValidateRole(role); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Role){func(r *Role) { r.PolicyRefs = nil }, func(r *Role) { r.PolicyRefs = []string{"catalog-read", "catalog-read"} }, func(r *Role) { r.PolicyRefs = []string{"../other"} }} {
		bad := role
		mutate(&bad)
		if err := ValidateRole(bad); err == nil {
			t.Fatal("invalid Role was accepted")
		}
	}
	binding := RoleBinding{DocumentMeta: DocumentMeta{OrgID: "org:org-a", Name: "developers"}, RoleRef: "developer", Subjects: []Subject{{Kind: SubjectTeam, Name: "developers"}, {Kind: SubjectUser, Name: "user-a"}}}
	if err := ValidateRoleBinding(binding); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []RoleBinding{
		{DocumentMeta: binding.DocumentMeta, RoleRef: "developer"},
		{DocumentMeta: binding.DocumentMeta, RoleRef: "developer", Subjects: []Subject{{Kind: "ServiceAccount", Name: "robot"}}},
		{DocumentMeta: binding.DocumentMeta, RoleRef: "developer", Subjects: []Subject{{Kind: SubjectUser, Name: "user:user-a"}}},
		{DocumentMeta: binding.DocumentMeta, RoleRef: "developer", Subjects: []Subject{{Kind: SubjectTeam, Name: "*"}}},
		{DocumentMeta: binding.DocumentMeta, RoleRef: "developer", Subjects: []Subject{{Kind: SubjectTeam, Name: "developers"}, {Kind: SubjectTeam, Name: "developers"}}},
	} {
		if err := ValidateRoleBinding(bad); err == nil {
			t.Fatalf("invalid RoleBinding was accepted: %+v", bad)
		}
	}
}

func TestValidateResourcePolicy(t *testing.T) {
	t.Parallel()
	policy := ResourcePolicy{
		DocumentMeta: DocumentMeta{OrgID: "org:org-a", Name: "catalog-publication"},
		Statements:   []ResourcePolicyStatement{{Sid: "Publish", Effect: EffectAllow, Action: "catalog.items.publish", Resources: []string{"irn:inari:catalog:org-a:catalog_item/*"}, ClusterIDs: []string{"cluster-a", "cluster-b"}}},
	}
	if err := ValidateResourcePolicy(policy); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*ResourcePolicy){
		"identity action":        func(p *ResourcePolicy) { p.Statements[0].Action = "catalog.items.read" },
		"wrong publication kind": func(p *ResourcePolicy) { p.Statements[0].Action = "templates.templates.publish" },
		"duplicate clusters":     func(p *ResourcePolicy) { p.Statements[0].ClusterIDs = []string{"cluster-a", "cluster-a"} },
		"cluster wildcard":       func(p *ResourcePolicy) { p.Statements[0].ClusterIDs = []string{"*"} },
		"no action":              func(p *ResourcePolicy) { p.Statements[0].Action = "" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := policy
			mutate(&bad)
			if err := ValidateResourcePolicy(bad); err == nil {
				t.Fatal("invalid ResourcePolicy was accepted")
			}
		})
	}
}

func TestDecodeJSONDocumentRejectsUnknownConditionAndServerFields(t *testing.T) {
	t.Parallel()
	for name, input := range map[string]string{
		"condition":                `{"orgId":"org:org-a","name":"p","statements":[{"sid":"s","effect":"Allow","actions":["organization.read"],"resources":["irn:inari:tenancy:org-a:organization/org-a"],"condition":"cel"}]}`,
		"role nesting":             `{"orgId":"org:org-a","name":"r","policyRefs":["p"],"roleRefs":["other"]}`,
		"resource policy subjects": `{"orgId":"org:org-a","name":"rp","subjects":[],"statements":[]}`,
		"client ownership":         `{"orgId":"org:org-a","name":"rp","ownership":"platform","statements":[]}`,
		"trailing document":        `{}` + `{}`,
	} {
		t.Run(name, func(t *testing.T) {
			var target any = &Policy{}
			if strings.Contains(name, "role") {
				target = &Role{}
			} else if strings.Contains(name, "resource") || strings.Contains(name, "ownership") {
				target = &ResourcePolicy{}
			}
			err := DecodeJSONDocument([]byte(input), target)
			if err == nil {
				t.Fatal("strict decode succeeded")
			}
			var validation *ValidationError
			if !errors.As(err, &validation) {
				t.Fatalf("error type = %T, want ValidationError", err)
			}
		})
	}
}
