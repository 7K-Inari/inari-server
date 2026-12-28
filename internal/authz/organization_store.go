package authz

import "fmt"

// OrganizationStoreResolver resolves an explicit organization to the shared store.
type OrganizationStoreResolver struct {
	shared *OpenFGAStore
}

// NewOrganizationStoreResolver constructs the Phase 0 shared-store resolver.
func NewOrganizationStoreResolver(shared *OpenFGAStore) (*OrganizationStoreResolver, error) {
	if shared == nil {
		return nil, fmt.Errorf("authz: shared OpenFGA store is required")
	}
	return &OrganizationStoreResolver{shared: shared}, nil
}

// StoreForOrganization resolves one validated organization without creating a store.
func (r *OrganizationStoreResolver) StoreForOrganization(orgID OrgID) (*OpenFGAStore, error) {
	if err := validateOrganizationID(string(orgID)); err != nil {
		return nil, err
	}
	if r == nil || r.shared == nil {
		return nil, fmt.Errorf("authz: shared OpenFGA store is not configured")
	}
	return r.shared, nil
}
