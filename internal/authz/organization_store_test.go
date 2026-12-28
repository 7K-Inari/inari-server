package authz

import "testing"

func TestOrganizationStoreResolverUsesSharedStore(t *testing.T) {
	shared := &OpenFGAStore{modelID: "model"}
	resolver, err := NewOrganizationStoreResolver(shared)
	if err != nil {
		t.Fatal(err)
	}
	first, err := resolver.StoreForOrganization("org:acme")
	if err != nil {
		t.Fatal(err)
	}
	second, err := resolver.StoreForOrganization("org:other")
	if err != nil {
		t.Fatal(err)
	}
	if first != shared || second != shared {
		t.Fatal("organizations did not resolve to the configured shared store")
	}
}

func TestOrganizationStoreResolverRejectsInvalidInput(t *testing.T) {
	if _, err := NewOrganizationStoreResolver(nil); err == nil {
		t.Fatal("nil shared store must be rejected")
	}
	resolver, err := NewOrganizationStoreResolver(&OpenFGAStore{})
	if err != nil {
		t.Fatal(err)
	}
	for _, orgID := range []string{"", "acme", "organization:acme", "org:", "org:acme:other", "org:acme/other"} {
		if store, err := resolver.StoreForOrganization(OrgID(orgID)); err == nil {
			t.Errorf("invalid organization %q resolved to %+v", orgID, store)
		}
	}
}
