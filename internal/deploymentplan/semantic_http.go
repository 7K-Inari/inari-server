package deploymentplan

import (
	"context"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/inventory"
	"github.com/7K-Inari/inari-server/internal/orgauth"
	"github.com/7K-Inari/inari-server/internal/types"
)

// SemanticHandler is the unregistered ModelV2 deployment-plan REST adapter.
type SemanticHandler struct {
	svc        *Service
	tenants    TenantResolver
	authorizer authz.SemanticAuthorizer
	repoWrite  RepoWriteEnforcer
}

func NewSemanticHandler(svc *Service, tenants TenantResolver, authorizer authz.SemanticAuthorizer, semanticCatalog SemanticCatalog, registrationOnly ...bool) (*SemanticHandler, error) {
	if len(registrationOnly) > 1 {
		return nil, errors.New("deploymentplan: invalid registration mode")
	}
	if len(registrationOnly) == 1 && registrationOnly[0] {
		return &SemanticHandler{}, nil
	}
	semantic, err := NewSemanticService(svc, authorizer, semanticCatalog)
	if err != nil {
		return nil, err
	}
	return &SemanticHandler{svc: semantic, tenants: tenants, authorizer: authorizer}, nil
}

func (h *SemanticHandler) WithRepoWriteEnforcement(enforcer RepoWriteEnforcer) *SemanticHandler {
	h.repoWrite = enforcer
	return h
}

func (h *SemanticHandler) authorize(ctx context.Context, slug string, mutate bool) (*types.Organization, *authn.Identity, error) {
	org, id, err := orgauth.AuthorizeSemantic(ctx, h.tenants, h.authorizer, slug, "organization.read")
	if err != nil {
		return nil, nil, err
	}
	if mutate && org.Status != types.OrgStatusActive {
		return nil, nil, huma.Error409Conflict("tenant is not active")
	}
	return org, id, nil
}

func (h *SemanticHandler) authorizeInstance(ctx context.Context, org *types.Organization, id *authn.Identity, instanceID string) error {
	if h.svc.instances == nil {
		return errors.New("deploymentplan: semantic instance resolver is not configured")
	}
	instance, err := h.svc.instances.Get(ctx, org.ID, instanceID)
	if err != nil {
		return err
	}
	resource, err := iam.StructuralResourceRef(org.ID, "resource_instance", instance.ID)
	if err != nil {
		return err
	}
	allowed, err := h.authorizer.Check(ctx, authz.CheckRequest{
		OrgID: authz.OrgID(org.ID), Subject: authz.Subject{OrgID: authz.OrgID(org.ID), UserID: id.Subject},
		Action: "resource_instances.read", Resource: resource,
	})
	if err != nil {
		return err
	}
	if !allowed {
		return inventory.ErrInstanceNotFound
	}
	return nil
}

func (h *SemanticHandler) RegisterRoutes(api huma.API) {
	huma.Register(api, huma.Operation{OperationID: "preflightDeploymentPlan", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/deployment-plans/preflight", Summary: "Normalize a deployment plan and list entitled targets", Security: httpserver.SecurityRequirement()}, h.preflight)
	huma.Register(api, huma.Operation{OperationID: "submitDeploymentPlan", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/deployment-plans", Summary: "Revalidate and submit a normalized deployment plan", Security: httpserver.SecurityRequirement()}, h.submit)
	huma.Register(api, huma.Operation{OperationID: "getDeploymentPlan", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/deployment-plans/{id}", Summary: "Get deployment plan and companion state", Security: httpserver.SecurityRequirement()}, h.get)
	huma.Register(api, huma.Operation{OperationID: "getInstanceObservability", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/instances/{id}/observability", Summary: "Get existing-instance companion readiness and verified links", Security: httpserver.SecurityRequirement()}, h.instanceObservability)
}

func (h *SemanticHandler) preflight(ctx context.Context, in *preflightInput) (*preflightOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, true)
	if err != nil {
		return nil, err
	}
	preflight, err := h.svc.Preflight(ctx, in.Body, org.ID, org.Slug, id.Subject)
	if err != nil {
		return nil, httpError(err)
	}
	out := &preflightOutput{}
	out.Body.Preflight = *preflight
	return out, nil
}

func (h *SemanticHandler) submit(ctx context.Context, in *submitInput) (*submitOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, true)
	if err != nil {
		return nil, err
	}
	if in.Body.IdempotencyKey == "" {
		return nil, huma.Error400BadRequest("idempotencyKey is required")
	}
	if h.repoWrite != nil {
		if in.Body.Operation == OperationProvisionExisting {
			err = h.repoWrite.EnforceRecordedRepoWrite(ctx, id, org.ID, in.Body.InstanceID)
		} else {
			err = h.repoWrite.EnforceRepoWrite(ctx, id, org.ID, in.Body.Deployment.RepoID)
		}
		if err != nil {
			return nil, err
		}
	}
	plan, err := h.svc.Submit(ctx, in.Body, org.ID, org.Slug, id.Subject)
	if err != nil {
		return nil, httpError(err)
	}
	out := &submitOutput{}
	out.Body.Plan = *plan
	return out, nil
}

func (h *SemanticHandler) get(ctx context.Context, in *getPlanInput) (*getPlanOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, false)
	if err != nil {
		return nil, err
	}
	plan, err := h.svc.store.GetPlan(ctx, org.ID, in.ID)
	if err != nil {
		return nil, httpError(err)
	}
	if plan.AppInstanceID != "" {
		if err := h.authorizeInstance(ctx, org, id, plan.AppInstanceID); err != nil {
			return nil, httpError(err)
		}
	}
	plan, err = h.svc.Get(ctx, org.ID, in.ID, id.Subject)
	if err != nil {
		return nil, httpError(err)
	}
	out := &getPlanOutput{}
	out.Body.Plan = *plan
	return out, nil
}

func (h *SemanticHandler) instanceObservability(ctx context.Context, in *instanceInput) (*instanceOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, false)
	if err != nil {
		return nil, err
	}
	if err := h.authorizeInstance(ctx, org, id, in.ID); err != nil {
		return nil, httpError(err)
	}
	status, err := h.svc.InstanceObservability(ctx, org.ID, in.ID, id.Subject)
	if err != nil {
		return nil, httpError(err)
	}
	out := &instanceOutput{}
	out.Body.Observability = *status
	return out, nil
}
