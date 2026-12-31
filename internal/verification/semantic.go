package verification

import (
	"context"
	"errors"
	"fmt"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/inventory"
	"github.com/7K-Inari/inari-server/internal/orgauth"
	"github.com/7K-Inari/inari-server/internal/resourcetargets"
	"github.com/7K-Inari/inari-server/internal/types"
	"github.com/danielgtaylor/huma/v2"
)

// SemanticHandler applies typed suite, target, and parent-instance decisions.
type SemanticHandler struct {
	svc        *Service
	tenants    TenantResolver
	authorizer authz.SemanticAuthorizer
}

func NewSemanticHandler(svc *Service, tenants TenantResolver, authorizer authz.SemanticAuthorizer, registrationOnly ...bool) (*SemanticHandler, error) {
	if len(registrationOnly) > 1 {
		return nil, errors.New("verification: invalid registration mode")
	}
	if len(registrationOnly) == 1 && registrationOnly[0] {
		return &SemanticHandler{}, nil
	}
	if svc == nil || svc.db == nil || svc.store == nil || svc.instances == nil || tenants == nil || authorizer == nil {
		return nil, errors.New("verification: semantic handler dependencies are required")
	}
	return &SemanticHandler{svc: svc, tenants: tenants, authorizer: authorizer}, nil
}

func (h *SemanticHandler) authorize(ctx context.Context, slug string, action authz.Action, manage bool) (*types.Organization, *authn.Identity, error) {
	org, id, err := orgauth.AuthorizeSemantic(ctx, h.tenants, h.authorizer, slug, action)
	if err != nil {
		return nil, nil, err
	}
	if manage && org.Status != types.OrgStatusActive {
		return nil, nil, huma.Error409Conflict("tenant is being deleted and no longer accepts changes")
	}
	return org, id, nil
}

func (h *SemanticHandler) subject(org *types.Organization, id *authn.Identity) authz.Subject {
	return authz.Subject{OrgID: authz.OrgID(org.ID), UserID: id.Subject}
}

func (h *SemanticHandler) checkTarget(ctx context.Context, org *types.Organization, id *authn.Identity, targetID string, action authz.Action) error {
	var owner string
	if err := h.svc.db.Pool.QueryRow(ctx, `SELECT org_id FROM resource_targets WHERE id=$1`, targetID).Scan(&owner); err != nil || owner != org.ID {
		return resourcetargets.ErrTargetNotFound
	}
	resource, err := iam.StructuralResourceRef(org.ID, "resource_target", targetID)
	if err != nil {
		return err
	}
	allowed, err := h.authorizer.Check(ctx, authz.CheckRequest{OrgID: authz.OrgID(org.ID), Subject: h.subject(org, id), Action: action, Resource: resource})
	if err != nil {
		return err
	}
	if !allowed {
		return resourcetargets.ErrTargetDenied
	}
	return nil
}

func (h *SemanticHandler) checkEnvironment(ctx context.Context, org *types.Organization, id *authn.Identity, environmentID string, action authz.Action) error {
	environment, err := h.svc.store.GetEnvironmentPolicy(ctx, h.svc.db.Pool, org.ID, environmentID)
	if err != nil {
		return err
	}
	return h.checkTarget(ctx, org, id, environment.TargetID, action)
}

func (h *SemanticHandler) checkGrant(ctx context.Context, org *types.Organization, id *authn.Identity, grantID string, action authz.Action) error {
	grant, err := h.svc.store.GetGrant(ctx, h.svc.db.Pool, org.ID, grantID)
	if err != nil {
		return err
	}
	return h.checkEnvironment(ctx, org, id, grant.EnvironmentPolicyID, action)
}

func (h *SemanticHandler) checkInstance(ctx context.Context, org *types.Organization, id *authn.Identity, instanceID string, action authz.Action) error {
	instance, err := h.svc.instances.Get(ctx, h.svc.db.Pool, instanceID)
	if err != nil {
		return err
	}
	if instance.OrgID != org.ID {
		return inventory.ErrInstanceNotFound
	}
	resource, err := iam.StructuralResourceRef(org.ID, "resource_instance", instance.ID)
	if err != nil {
		return err
	}
	allowed, err := h.authorizer.Check(ctx, authz.CheckRequest{OrgID: authz.OrgID(org.ID), Subject: h.subject(org, id), Action: action, Resource: resource})
	if err != nil {
		return fmt.Errorf("verification: semantic instance check: %w", err)
	}
	if !allowed {
		return inventory.ErrInstanceNotFound
	}
	return nil
}
