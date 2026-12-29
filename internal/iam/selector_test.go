package iam

import (
	"testing"
)

func TestClassifyStatementSelection(t *testing.T) {
	orgID := "org:acme"
	exactIRN := NewWholeTypeIRN(orgID, "catalog_item")
	exactIRN = exactIRN[:len(exactIRN)-1] + "item-b"
	secondIRN := exactIRN[:len(exactIRN)-1] + "a"
	tests := []struct {
		name      string
		resources []string
		selector  *ResourceSelector
		wantMode  selectionMode
		wantKind  string
	}{
		{name: "exact", resources: []string{exactIRN, secondIRN}, wantMode: selectionExact, wantKind: "catalog_item"},
		{name: "whole type", resources: []string{NewWholeTypeIRN(orgID, "template")}, wantMode: selectionWholeType, wantKind: "template"},
		{name: "typed", selector: &ResourceSelector{ResourceType: "catalog_item", Source: "discovered"}, wantMode: selectionTyped, wantKind: "catalog_item"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := classifyStatementSelection(orgID, test.resources, test.selector)
			if err != nil {
				t.Fatal(err)
			}
			if got.Mode != test.wantMode || got.ResourceType != test.wantKind {
				t.Fatalf("selection = %+v, want mode %s kind %s", got, test.wantMode, test.wantKind)
			}
		})
	}

	for _, test := range []struct {
		name      string
		resources []string
		selector  *ResourceSelector
	}{
		{name: "empty"},
		{name: "both", resources: []string{exactIRN}, selector: &ResourceSelector{ResourceType: "catalog_item"}},
		{name: "mixed kinds", resources: []string{exactIRN, NewWholeTypeIRN(orgID, "template")}},
		{name: "cross org", resources: []string{NewWholeTypeIRN("org:other", "catalog_item")}},
		{name: "unsupported selector", selector: &ResourceSelector{ResourceType: "template", Source: "template"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := classifyStatementSelection(orgID, test.resources, test.selector); err == nil {
				t.Fatal("classifyStatementSelection accepted invalid selection")
			}
		})
	}
}

func TestResolutionForSelectionCanonicalHashAndGenerations(t *testing.T) {
	orgID := "org:acme"
	selection := statementSelection{Mode: selectionTyped, ResourceType: "catalog_item", Selector: &ResourceSelector{ResourceType: "catalog_item", Source: "curated"}}
	first := selectorTestAttestation(t, orgID, "catalog_item", "core/z", "9")
	second := selectorTestAttestation(t, orgID, "catalog_item", "core/a", "4")
	forward, err := resolutionForSelection(orgID, selection, []ResourceAttestation{first, second})
	if err != nil {
		t.Fatal(err)
	}
	reverse, err := resolutionForSelection(orgID, selection, []ResourceAttestation{second, first})
	if err != nil {
		t.Fatal(err)
	}
	if forward.SelectionHash == "" || forward.SelectionHash != reverse.SelectionHash {
		t.Fatalf("selection hashes differ under input shuffle: %q vs %q", forward.SelectionHash, reverse.SelectionHash)
	}
	if len(forward.Resources) != 2 || forward.Resources[0].ResourceID != "core/a" || forward.Resources[1].ResourceID != "core/z" {
		t.Fatalf("resources are not canonically sorted: %+v", forward.Resources)
	}
	if forward.SourceGenerations["core/a"] != "4" || forward.SourceGenerations["core/z"] != "9" {
		t.Fatalf("source generations = %+v", forward.SourceGenerations)
	}

	changed := second
	changed.Resource.SourceGeneration = "5"
	changedResolution, err := resolutionForSelection(orgID, selection, []ResourceAttestation{first, changed})
	if err != nil {
		t.Fatal(err)
	}
	if changedResolution.SelectionHash == forward.SelectionHash {
		t.Fatal("source-generation change did not change selection hash")
	}

	whole := statementSelection{Mode: selectionWholeType, ResourceType: "catalog_item", Resources: []IRN{{Service: "catalog", Organization: "acme", ResourceType: "catalog_item", ResourceID: "*", WholeType: true}}}
	wholeResolution, err := resolutionForSelection(orgID, whole, nil)
	if err != nil {
		t.Fatal(err)
	}
	wholeWithInventory, err := resolutionForSelection(orgID, whole, []ResourceAttestation{first, second})
	if err != nil {
		t.Fatal(err)
	}
	if wholeResolution.SelectionHash == "" || wholeWithInventory.SelectionHash == wholeResolution.SelectionHash {
		t.Fatalf("whole-type identity hash = %q, publication inventory hash = %q; supplied publication matches must be represented", wholeResolution.SelectionHash, wholeWithInventory.SelectionHash)
	}
}

func TestResolutionForSelectionRejectsMismatchedStableIdentity(t *testing.T) {
	orgID := "org:acme"
	selection := statementSelection{Mode: selectionTyped, ResourceType: "catalog_item", Selector: &ResourceSelector{ResourceType: "catalog_item"}}
	attestation := selectorTestAttestation(t, orgID, "catalog_item", "core/payments", "core@1")
	attestation.StoredID = "core/other"
	if _, err := resolutionForSelection(orgID, selection, []ResourceAttestation{attestation}); err == nil {
		t.Fatal("attestation with mismatched stable and canonical resource identities was accepted")
	}
}

func selectorTestAttestation(t *testing.T, orgID, kind, id, generation string) ResourceAttestation {
	t.Helper()
	irn, err := NewIRN(orgID, kind, id)
	if err != nil {
		t.Fatal(err)
	}
	return ResourceAttestation{
		Resource:  ResolvedResource{IRN: irn.String(), ResourceType: kind, ResourceID: id, Organization: irn.Organization, SourceGeneration: generation},
		StoredID:  id,
		Ownership: OwnershipPlatform,
		Source:    "curated",
	}
}
