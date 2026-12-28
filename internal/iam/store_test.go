package iam

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateResolutionEnforcesIRNOrganization(t *testing.T) {
	t.Parallel()
	hash := "sha256:" + strings.Repeat("0", 64)
	for _, test := range []struct {
		name      string
		resources []string
		selector  *ResourceSelector
		resource  ResolvedResource
		wantErr   bool
	}{
		{
			name:     "selector accepts same organization",
			selector: &ResourceSelector{ResourceType: "catalog_item"},
			resource: ResolvedResource{IRN: "irn:inari:catalog:org-a:catalog_item/item-a", ResourceType: "catalog_item", ResourceID: "item-a", Organization: "org-a"},
		},
		{
			name:     "selector rejects cross organization IRN",
			selector: &ResourceSelector{ResourceType: "catalog_item"},
			resource: ResolvedResource{IRN: "irn:inari:catalog:org-b:catalog_item/item-b", ResourceType: "catalog_item", ResourceID: "item-b", Organization: "org-a"},
			wantErr:  true,
		},
		{
			name:      "whole type accepts same organization",
			resources: []string{"irn:inari:catalog:org-a:catalog_item/*"},
			resource:  ResolvedResource{IRN: "irn:inari:catalog:org-a:catalog_item/item-a", ResourceType: "catalog_item", ResourceID: "item-a", Organization: "org-a"},
		},
		{
			name:      "whole type rejects cross organization IRN",
			resources: []string{"irn:inari:catalog:org-a:catalog_item/*"},
			resource:  ResolvedResource{IRN: "irn:inari:catalog:org-b:catalog_item/item-b", ResourceType: "catalog_item", ResourceID: "item-b", Organization: "org-a"},
			wantErr:   true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := validateResolution("org:org-a", test.resources, test.selector, Resolution{
				Resources:     []ResolvedResource{test.resource},
				SelectionHash: hash,
			})
			if test.wantErr && !errors.Is(err, ErrResourceResolution) {
				t.Fatalf("error = %v, want ErrResourceResolution", err)
			}
			if !test.wantErr && err != nil {
				t.Fatalf("same-organization resolution was rejected: %v", err)
			}
		})
	}
}
