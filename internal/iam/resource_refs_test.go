package iam

import (
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func TestStructuralResourceRefCanonicalStoredIDs(t *testing.T) {
	for _, test := range []struct {
		kind, storedID, wantID string
	}{
		{kind: "cluster", storedID: "cluster:cluster-a", wantID: "cluster-a"},
		{kind: "resource_instance", storedID: "instance-a", wantID: "instance-a"},
		{kind: "resource_target", storedID: "resource_target:target-a", wantID: "target-a"},
		{kind: "addon", storedID: "ADDON-A", wantID: "ADDON-A"},
		{kind: "cloud_account", storedID: "cloudaccount:account-a", wantID: "account-a"},
		{kind: "policy_pack", storedID: "policypack:pack-a", wantID: "pack-a"},
		{kind: "cluster_set", storedID: "clusterset:set-a", wantID: "set-a"},
		{kind: "tenant_zone", storedID: "zone:zone-a", wantID: "zone-a"},
		{kind: "extension", storedID: "extension:ext-a", wantID: "ext-a"},
		{kind: "rollout", storedID: "rollout:rollout-a", wantID: "rollout-a"},
		{kind: "drift_event", storedID: "drift:drift-a", wantID: "drift-a"},
		{kind: "approval_request", storedID: "approval-a", wantID: "approval-a"},
		{kind: "notification_endpoint", storedID: "nep:endpoint-a", wantID: "endpoint-a"},
		{kind: "secret_store", storedID: "secretstore:store-a", wantID: "store-a"},
	} {
		ref, err := StructuralResourceRef("org:acme", test.kind, test.storedID)
		if err != nil {
			t.Errorf("StructuralResourceRef(%s): %v", test.kind, err)
			continue
		}
		want := authz.ResourceRef{OrgID: "org:acme", Kind: test.kind, ID: test.wantID}
		if ref != want {
			t.Errorf("StructuralResourceRef(%s, %q) = %+v, want %+v", test.kind, test.storedID, ref, want)
		}
	}
}

func TestStructuralResourceRefRejectsNonStructuralAndMalformedInputs(t *testing.T) {
	for _, test := range []struct {
		name, orgID, kind, storedID string
	}{
		{name: "audit non projection", orgID: "org:acme", kind: "audit_event", storedID: "event-a"},
		{name: "publishable", orgID: "org:acme", kind: "catalog_item", storedID: "core/widget"},
		{name: "organization", orgID: "org:acme", kind: "organization", storedID: "acme"},
		{name: "malformed org", orgID: "acme", kind: "extension", storedID: "extension:ext-a"},
		{name: "raw object", orgID: "org:acme", kind: "extension", storedID: "extension:extension:ext-a"},
		{name: "empty", orgID: "org:acme", kind: "extension", storedID: "extension:"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := StructuralResourceRef(test.orgID, test.kind, test.storedID); err == nil {
				t.Fatal("StructuralResourceRef accepted invalid input")
			}
		})
	}
}
