package iam

import (
	"strings"
	"testing"
)

func TestParseIRNMatrixResourcesAndRoundTrip(t *testing.T) {
	t.Parallel()
	tests := []struct {
		value   string
		service string
		kind    string
		id      string
	}{
		{"irn:inari:tenancy:org-a:organization/org-a", "tenancy", "organization", "org-a"},
		{"irn:inari:catalog:org-a:catalog_item/item-a", "catalog", "catalog_item", "item-a"},
		{"irn:inari:templates:org-a:template/template-a", "templates", "template", "template-a"},
		{"irn:inari:templates:org-a:scaffold_run/run-a", "templates", "scaffold_run", "run-a"},
		{"irn:inari:clusters:org-a:cluster/cluster-a", "clusters", "cluster", "cluster-a"},
		{"irn:inari:resources:org-a:resource_instance/instance-a", "resources", "resource_instance", "instance-a"},
		{"irn:inari:resourcetargets:org-a:resource_target/target-a", "resourcetargets", "resource_target", "target-a"},
		{"irn:inari:cloudaccounts:org-a:cloud_account/account-a", "cloudaccounts", "cloud_account", "account-a"},
		{"irn:inari:policies:org-a:policy_pack/pack-a", "policies", "policy_pack", "pack-a"},
		{"irn:inari:fleet:org-a:cluster_set/set-a", "fleet", "cluster_set", "set-a"},
		{"irn:inari:zones:org-a:tenant_zone/zone-a", "zones", "tenant_zone", "zone-a"},
		{"irn:inari:extensions:org-a:extension/ext-a", "extensions", "extension", "ext-a"},
		{"irn:inari:fleet:org-a:rollout/rollout-a", "fleet", "rollout", "rollout-a"},
		{"irn:inari:fleet:org-a:drift_event/drift-a", "fleet", "drift_event", "drift-a"},
		{"irn:inari:approvals:org-a:approval_request/approval-a", "approvals", "approval_request", "approval-a"},
		{"irn:inari:audit:org-a:audit_event/audit-a", "audit", "audit_event", "audit-a"},
		{"irn:inari:notifications:org-a:notification_endpoint/endpoint-a", "notifications", "notification_endpoint", "endpoint-a"},
		{"irn:inari:secretstores:org-a:secret_store/store-a", "secretstores", "secret_store", "store-a"},
		{"irn:inari:addons:org-a:addon/addon-a", "addons", "addon", "addon-a"},
	}
	for _, test := range tests {
		t.Run(test.kind, func(t *testing.T) {
			irn, err := ParseIRN(test.value)
			if err != nil {
				t.Fatalf("ParseIRN: %v", err)
			}
			if irn.Service != test.service || irn.ResourceType != test.kind || irn.ResourceID != test.id || irn.Organization != "org-a" {
				t.Fatalf("parsed IRN = %+v", irn)
			}
			if irn.WholeType {
				t.Fatal("exact resource marked whole-type")
			}
			if got := irn.String(); got != test.value {
				t.Fatalf("round trip = %q, want %q", got, test.value)
			}
			if err := irn.ValidateForOrg("org:org-a"); err != nil {
				t.Fatalf("same-org validation: %v", err)
			}
			ref, err := irn.ResourceRef("org:org-a")
			if err != nil {
				t.Fatalf("ResourceRef: %v", err)
			}
			object, err := ref.OpenFGAObject()
			if err != nil || !strings.HasSuffix(object, ":"+test.id) {
				t.Fatalf("OpenFGA object = %q, %v", object, err)
			}
			if err := irn.ValidateForOrg("org:org-b"); err == nil {
				t.Fatal("cross-organization IRN was accepted")
			}
		})
	}
}

func TestWholeTypeIRN(t *testing.T) {
	t.Parallel()
	irn, err := NewIRN("org:org-a", "catalog_item", "*")
	if err != nil {
		t.Fatal(err)
	}
	if !irn.WholeType || irn.String() != "irn:inari:catalog:org-a:catalog_item/*" {
		t.Fatalf("whole-type IRN = %+v / %q", irn, irn.String())
	}
	if _, err := irn.ResourceRef("org:org-a"); err == nil {
		t.Fatal("whole-type IRN converted to an exact OpenFGA object")
	}
	if _, err := NewIRN("org:org-a", "organization", "*"); err == nil {
		t.Fatal("organization whole-type IRN was accepted")
	}
}

func TestParseIRNRejectsMalformedAndNonCanonicalValues(t *testing.T) {
	t.Parallel()
	values := []string{
		"", "catalog:item", "irn:aws:catalog:org-a:catalog_item/item-a",
		"irn:inari:catalog:org-a:catalog_item", "irn:inari:catalog:org-a:/item-a",
		"irn:inari:wrong:org-a:catalog_item/item-a", "irn:inari:catalog:org-a:unknown/item-a",
		"irn:inari:catalog:*:catalog_item/item-a", "irn:inari:catalog:org-a:catalog_item/item-*",
		"irn:inari:catalog:org-a:catalog_item/*suffix", "irn:inari:catalog:org-a:catalog_item/ ite m-a",
		"irn:inari:catalog:org-a:catalog_item/item?x", "irn:inari:catalog:org-a:catalog_item/item#x",
		"irn:inari:tenancy:org-a:organization/other", "irn:inari:catalog:org-a:catalog:item/item",
	}
	for _, value := range values {
		t.Run(value, func(t *testing.T) {
			if _, err := ParseIRN(value); err == nil {
				t.Fatalf("ParseIRN(%q) succeeded", value)
			}
		})
	}
}

func FuzzParseIRNDoesNotPanic(f *testing.F) {
	for _, seed := range []string{"", "irn:inari:catalog:org-a:catalog_item/item-a", "irn:inari:catalog:org-a:catalog_item/*", "::::", "*"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		irn, err := ParseIRN(value)
		if err == nil {
			if reparsed, err := ParseIRN(irn.String()); err != nil || reparsed != irn {
				t.Fatalf("round trip failed: %+v, %v", reparsed, err)
			}
		}
	})
}
