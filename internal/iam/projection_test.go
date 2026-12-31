package iam

import (
	"reflect"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func TestProjectionResourceRefIsDeterministicAndOrganizationFenced(t *testing.T) {
	base, err := ProjectionResourceRef("org:acme", "catalog_item", "global/payments", OwnershipPlatform)
	if err != nil {
		t.Fatal(err)
	}
	again, err := ProjectionResourceRef("org:acme", "catalog_item", "global/payments", OwnershipPlatform)
	if err != nil {
		t.Fatal(err)
	}
	if base != again {
		t.Fatalf("non-deterministic refs: %+v != %+v", base, again)
	}
	object, err := base.OpenFGAObject()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(object, "catalog_item:") || len(object) > 512 {
		t.Fatalf("invalid projected object %q", object)
	}
	variants := []struct {
		org, kind, id string
		ownership     ResourceOwnership
	}{
		{"org:other", "catalog_item", "global/payments", OwnershipPlatform},
		{"org:acme", "template", "global/payments", OwnershipPlatform},
		{"org:acme", "catalog_item", "global/other", OwnershipPlatform},
		{"org:acme", "catalog_item", "global/payments", OwnershipOrganization},
	}
	for _, variant := range variants {
		got, err := ProjectionResourceRef(variant.org, variant.kind, variant.id, variant.ownership)
		if err != nil {
			t.Fatal(err)
		}
		if got.ID == base.ID {
			t.Fatalf("collision between %+v and %+v", base, variant)
		}
		if !projectionObjectBelongsToOrg(mustProjectionObject(t, got), variant.org) {
			t.Fatalf("projected object %q does not belong to %s", got.ID, variant.org)
		}
	}
	if projectionObjectBelongsToOrg(object, "org:other") {
		t.Fatal("org A projected object was attributed to org B")
	}
}

func TestProjectionResourceRefSeparatorsLongIDsAndValidation(t *testing.T) {
	first, err := ProjectionResourceRef("org:acme", "catalog_item", "a/b", OwnershipPlatform)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ProjectionResourceRef("org:acme", "catalog_item", "a:b", OwnershipPlatform)
	if err != nil {
		t.Fatal(err)
	}
	third, err := ProjectionResourceRef("org:acme", "catalog_item", "a\x00b", OwnershipPlatform)
	if err != nil {
		t.Fatal(err)
	}
	if first.ID == second.ID || first.ID == third.ID || second.ID == third.ID {
		t.Fatal("ambiguous stable IDs collided")
	}
	long, err := ProjectionResourceRef("org:acme", "template", strings.Repeat("x", 4096), OwnershipOrganization)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := long.OpenFGAObject(); err != nil {
		t.Fatalf("long stable ID must still produce a bounded object: %v", err)
	}
	for _, test := range []struct{ org, kind, id, ownership string }{
		{"", "catalog_item", "id", string(OwnershipPlatform)},
		{"org:acme", "cluster", "id", string(OwnershipOrganization)},
		{"org:acme", "catalog_item", "", string(OwnershipOrganization)},
		{"org:acme", "catalog_item", "id", "attacker"},
	} {
		if _, err := ProjectionResourceRef(test.org, test.kind, test.id, ResourceOwnership(test.ownership)); err == nil {
			t.Fatalf("accepted invalid input %+v", test)
		}
	}
}

func TestProjectCompilationUsesMatchingAttestationForEveryPublishableEdge(t *testing.T) {
	compilation, attestations := projectionCatalogCompilation(t, "org:acme", "user:alice", "allow_catalog_items_read", OwnershipPlatform)
	projected, err := projectCompilation(compilation, attestations)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := ProjectionResourceRef("org:acme", "catalog_item", "global/payments", OwnershipPlatform)
	if err != nil {
		t.Fatal(err)
	}
	object := mustProjectionObject(t, ref)
	if len(projected.Relationships) != 2 {
		t.Fatalf("projected relationships = %+v, want identity + publication", projected.Relationships)
	}
	for _, tuple := range projected.Relationships {
		if tuple.Object != object {
			t.Fatalf("tuple object = %q, want %q", tuple.Object, object)
		}
	}
	if projected.Provenance[0].Chain.ResourceIRN != compilation.Provenance[0].Chain.ResourceIRN {
		t.Fatal("logical explanation IRN was rewritten")
	}
	if compilation.Relationships[0].Object != "catalog_item:global/payments" {
		t.Fatal("compiler compilation was mutated")
	}
}

func TestProjectCompilationPreservesWholeTypeAndStructuralFacts(t *testing.T) {
	orgID := "org:acme"
	orgIRN, err := NewIRN(orgID, "organization", "acme")
	if err != nil {
		t.Fatal(err)
	}
	identity := authz.Tuple{User: "user:alice", Relation: "allow_organization_read", Object: "organization:acme"}
	clusterIRN, err := NewIRN(orgID, "cluster", "cluster-a")
	if err != nil {
		t.Fatal(err)
	}
	parent := authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: "organization", ID: "acme"}
	cluster := ResourceAttestation{
		Resource: ResolvedResource{IRN: clusterIRN.String(), ResourceType: "cluster", ResourceID: "cluster-a", Organization: "acme"},
		StoredID: "cluster-a", Ownership: OwnershipOrganization, Parent: &parent,
	}
	structural := authz.Tuple{User: "organization:acme", Relation: authz.RelationParent, Object: "cluster:cluster-a"}
	compilation := Compilation{
		OrgID: orgID, Relationships: authz.CanonicalTuples([]authz.Tuple{identity, structural}),
		Provenance:        []RelationshipProvenance{{Relationship: identity, Chain: StatementProvenance{ResourceIRN: orgIRN.String()}}},
		StructuralParents: []ResourceAttestation{cluster},
	}
	projected, err := projectCompilation(compilation, []ResourceAttestation{cluster})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(projected.Relationships, authz.CanonicalTuples(compilation.Relationships)) {
		t.Fatalf("non-publishable facts changed: %+v", projected.Relationships)
	}
}

func TestScaffoldRunCanonicalProjectionID(t *testing.T) {
	for _, test := range []struct {
		stored string
		want   string
	}{
		{stored: "run:abc-123", want: "abc-123"},
		{stored: "abc-123", want: ""},
		{stored: "run:run:abc-123", want: ""},
		{stored: "run:", want: ""},
		{stored: "run:bad:id", want: ""},
		{stored: "run:bad id", want: ""},
	} {
		if got := canonicalStoredResourceID("scaffold_run", test.stored); got != test.want {
			t.Errorf("canonicalStoredResourceID(scaffold_run, %q) = %q, want %q", test.stored, got, test.want)
		}
	}
}

func TestProjectCompilationFailsClosedOnAttestationDrift(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Compilation, *[]ResourceAttestation)
	}{
		{"missing", func(_ *Compilation, a *[]ResourceAttestation) { *a = nil }},
		{"ambiguous ownership", func(_ *Compilation, a *[]ResourceAttestation) {
			duplicate := (*a)[0]
			duplicate.Ownership = OwnershipOrganization
			*a = append(*a, duplicate)
		}},
		{"cross org", func(_ *Compilation, a *[]ResourceAttestation) {
			irn, _ := NewIRN("org:other", "catalog_item", "global/payments")
			(*a)[0].Resource.IRN = irn.String()
			(*a)[0].Resource.Organization = "other"
		}},
		{"stable ID mismatch", func(_ *Compilation, a *[]ResourceAttestation) { (*a)[0].StoredID = "other" }},
		{"untracked relationship", func(c *Compilation, _ *[]ResourceAttestation) {
			c.Relationships = append(c.Relationships, authz.Tuple{User: "user:alice", Relation: "deny_catalog_items_read", Object: "catalog_item:untracked"})
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			compilation, attestations := projectionCatalogCompilation(t, "org:acme", "user:alice", "allow_catalog_items_read", OwnershipPlatform)
			test.mutate(&compilation, &attestations)
			if _, err := projectCompilation(compilation, attestations); err == nil {
				t.Fatal("expected attestation failure")
			}
		})
	}
}

func projectionCatalogCompilation(t *testing.T, orgID, user, relation string, ownership ResourceOwnership) (Compilation, []ResourceAttestation) {
	t.Helper()
	irn, err := NewIRN(orgID, "catalog_item", "global/payments")
	if err != nil {
		t.Fatal(err)
	}
	attestation := ResourceAttestation{
		Resource: ResolvedResource{IRN: irn.String(), ResourceType: "catalog_item", ResourceID: "global/payments", Organization: irn.Organization},
		StoredID: "global/payments", Ownership: ownership,
	}
	identity := authz.Tuple{User: user, Relation: relation, Object: "catalog_item:global/payments"}
	publication := authz.Tuple{User: "organization:" + irn.Organization, Relation: authz.RelationParent, Object: identity.Object}
	return Compilation{
		OrgID: orgID, Relationships: authz.CanonicalTuples([]authz.Tuple{identity, publication}),
		Provenance: []RelationshipProvenance{{Relationship: identity, Chain: StatementProvenance{ResourceIRN: irn.String()}}},
		Publications: []PublicationDecision{{
			Resource:  authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: "catalog_item", ID: "global/payments"},
			Parent:    authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: "organization", ID: irn.Organization},
			Ownership: ownership, Published: true, Edge: &publication,
		}},
	}, []ResourceAttestation{attestation}
}

func mustProjectionObject(t *testing.T, ref authz.ResourceRef) string {
	t.Helper()
	object, err := ref.OpenFGAObject()
	if err != nil {
		t.Fatal(err)
	}
	return object
}
