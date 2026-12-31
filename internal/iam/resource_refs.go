package iam

import (
	"fmt"

	"github.com/7K-Inari/inari-server/internal/authz"
)

// StructuralResourceRef returns the canonical consumer ref for a stored domain ID.
// Publishable catalog/template resources deliberately use ProjectionResourceRef
// instead; audit events have organization-level rather than per-row decisions.
func StructuralResourceRef(orgID, kind, storedID string) (authz.ResourceRef, error) {
	if _, ok := structuralQueryForKind(kind); !ok {
		switch kind {
		case "cluster", "resource_instance", "resource_target", "addon":
		default:
			return authz.ResourceRef{}, fmt.Errorf("%w: no structural consumer ref for %s", ErrResourceResolution, kind)
		}
	}
	canonicalID := canonicalStoredResourceID(kind, storedID)
	if canonicalID == "" {
		return authz.ResourceRef{}, fmt.Errorf("%w: empty canonical %s identity", ErrResourceResolution, kind)
	}
	irn, err := NewIRN(orgID, kind, canonicalID)
	if err != nil {
		return authz.ResourceRef{}, fmt.Errorf("%w: stored %s identity: %v", ErrResourceResolution, kind, err)
	}
	ref, err := irn.ResourceRef(orgID)
	if err != nil {
		return authz.ResourceRef{}, fmt.Errorf("%w: structural %s ref: %v", ErrResourceResolution, kind, err)
	}
	return ref, nil
}
