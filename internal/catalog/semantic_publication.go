package catalog

import (
	"context"
	"errors"
	"fmt"

	"github.com/7K-Inari/inari-server/internal/authz"
)

// PublicationParentChecker reads final publication edges without evaluating identity policy.
type PublicationParentChecker interface {
	Published(ctx context.Context, parent, resource authz.ResourceRef) (bool, error)
}

type projectionCheckStore interface {
	Check(ctx context.Context, user, relation, object string) (bool, error)
	AuthorizationModelVersion() string
}

// OpenFGAPublicationChecker reads canonical parent edges from one pinned ModelV2 store.
type OpenFGAPublicationChecker struct {
	store projectionCheckStore
}

func NewOpenFGAPublicationChecker(store projectionCheckStore) (*OpenFGAPublicationChecker, error) {
	if store == nil {
		return nil, errors.New("catalog: publication store is required")
	}
	if store.AuthorizationModelVersion() != authz.ModelV2Version {
		return nil, errors.New("catalog: publication store is not pinned ModelV2")
	}
	return &OpenFGAPublicationChecker{store: store}, nil
}

// Published checks one final parent edge and never grants identity access.
func (c *OpenFGAPublicationChecker) Published(ctx context.Context, parent, resource authz.ResourceRef) (bool, error) {
	if c == nil || c.store == nil {
		return false, errors.New("catalog: publication checker is not configured")
	}
	if parent.OrgID != resource.OrgID {
		return false, errors.New("catalog: publication parent and resource organizations differ")
	}
	if parent.Kind != "organization" && parent.Kind != "cluster" {
		return false, fmt.Errorf("catalog: invalid publication parent kind %q", parent.Kind)
	}
	if resource.Kind != "catalog_item" && resource.Kind != "template" {
		return false, fmt.Errorf("catalog: invalid publishable resource kind %q", resource.Kind)
	}
	parentObject, err := parent.OpenFGAObject()
	if err != nil {
		return false, fmt.Errorf("catalog: invalid publication parent: %w", err)
	}
	resourceObject, err := resource.OpenFGAObject()
	if err != nil {
		return false, fmt.Errorf("catalog: invalid publication resource: %w", err)
	}
	published, err := c.store.Check(ctx, parentObject, authz.RelationParent, resourceObject)
	if err != nil {
		return false, fmt.Errorf("catalog: read publication parent: %w", err)
	}
	return published, nil
}
