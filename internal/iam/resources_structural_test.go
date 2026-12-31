package iam

import "testing"

func TestStructuralQueryUsesStableConsumerIdentityAndOwnership(t *testing.T) {
	cloud, ok := structuralQueryForKind("cloud_account")
	if !ok || cloud.idColumn != "id" || cloud.orgColumn != "org_id" {
		t.Fatalf("cloud account query = %+v, %t; want stable row id in org_id scope", cloud, ok)
	}
	zone, ok := structuralQueryForKind("tenant_zone")
	if !ok || zone.idColumn != "id" || zone.orgColumn != "owner_org_id" {
		t.Fatalf("tenant zone query = %+v, %t; want stable row id in owner_org_id scope", zone, ok)
	}
	if _, ok := structuralQueryForKind("audit_event"); ok {
		t.Fatal("audit events must not be bulk-projected as structural resources")
	}
	if prefix := structuralStoredIDPrefix("scaffold_run"); prefix != "run:" {
		t.Fatalf("scaffold run stored-ID prefix = %q, want run:", prefix)
	}
}

func TestCanonicalStoredResourceIDRemainingDomainPrefixes(t *testing.T) {
	for _, test := range []struct {
		kind, storedID, want string
	}{
		{kind: "cloud_account", storedID: "cloudaccount:account-a", want: "account-a"},
		{kind: "policy_pack", storedID: "policypack:pack-a", want: "pack-a"},
		{kind: "cluster_set", storedID: "clusterset:set-a", want: "set-a"},
		{kind: "tenant_zone", storedID: "zone:zone-a", want: "zone-a"},
		{kind: "extension", storedID: "extension:ext-a", want: "ext-a"},
		{kind: "rollout", storedID: "rollout:rollout-a", want: "rollout-a"},
		{kind: "drift_event", storedID: "drift:drift-a", want: "drift-a"},
		{kind: "notification_endpoint", storedID: "nep:endpoint-a", want: "endpoint-a"},
		{kind: "secret_store", storedID: "secretstore:store-a", want: "store-a"},
	} {
		if got := canonicalStoredResourceID(test.kind, test.storedID); got != test.want {
			t.Errorf("canonicalStoredResourceID(%s, %q) = %q, want %q", test.kind, test.storedID, got, test.want)
		}
	}
}
