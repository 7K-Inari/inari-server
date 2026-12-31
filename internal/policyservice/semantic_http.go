package policyservice

import (
	"context"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/orgauth"
	"github.com/7K-Inari/inari-server/internal/types"
)

// SemanticHandler is the unregistered ModelV2 policy-service REST adapter.
type SemanticHandler struct {
	semantic   *SemanticService
	tenants    TenantResolver
	authorizer authz.SemanticAuthorizer
}

func NewSemanticHandler(svc *Service, tenants TenantResolver, authorizer authz.SemanticAuthorizer, targets SemanticTargets, registrationOnly ...bool) (*SemanticHandler, error) {
	if len(registrationOnly) > 1 {
		return nil, errors.New("policyservice: invalid registration mode")
	}
	if len(registrationOnly) == 1 && registrationOnly[0] {
		return &SemanticHandler{}, nil
	}
	semantic, err := NewSemanticService(svc, authorizer, targets)
	if err != nil {
		return nil, err
	}
	return &SemanticHandler{semantic: semantic, tenants: tenants, authorizer: authorizer}, nil
}

func (h *SemanticHandler) authorize(ctx context.Context, slug string, action authz.Action) (*types.Organization, *authn.Identity, error) {
	return orgauth.AuthorizeSemantic(ctx, h.tenants, h.authorizer, slug, action)
}

func (h *SemanticHandler) subject(org *types.Organization, id *authn.Identity) authz.Subject {
	return authz.Subject{OrgID: authz.OrgID(org.ID), UserID: id.Subject}
}

func (h *SemanticHandler) RegisterRoutes(api huma.API) {
	huma.Register(api, huma.Operation{OperationID: "createPolicy", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/policies", Summary: "Create a policy (rego, target request|render)", Security: httpserver.SecurityRequirement()}, h.createPolicy)
	huma.Register(api, huma.Operation{OperationID: "listPolicies", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/policies", Summary: "List policies (org + platform-global)", Security: httpserver.SecurityRequirement()}, h.listPolicies)
	huma.Register(api, huma.Operation{OperationID: "evaluatePolicies", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/policies/evaluate", Summary: "Dry-run pre-flight policy evaluation", Security: httpserver.SecurityRequirement()}, h.evaluate)
	huma.Register(api, huma.Operation{OperationID: "getPolicy", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/policies/{id}", Summary: "Get a policy", Security: httpserver.SecurityRequirement()}, h.getPolicy)
	huma.Register(api, huma.Operation{OperationID: "updatePolicy", Method: http.MethodPut, Path: "/api/v1/tenants/{org}/policies/{id}", Summary: "Update a policy", Security: httpserver.SecurityRequirement()}, h.updatePolicy)
	huma.Register(api, huma.Operation{OperationID: "deletePolicy", Method: http.MethodDelete, Path: "/api/v1/tenants/{org}/policies/{id}", Summary: "Delete a policy", Security: httpserver.SecurityRequirement()}, h.deletePolicy)
	huma.Register(api, huma.Operation{OperationID: "createPolicyPack", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/policy-packs", Summary: "Create a policy pack (kyverno|cel-vap)", Security: httpserver.SecurityRequirement()}, h.createPack)
	huma.Register(api, huma.Operation{OperationID: "listPolicyPacks", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/policy-packs", Summary: "List policy packs (org + platform-global)", Security: httpserver.SecurityRequirement()}, h.listPacks)
	huma.Register(api, huma.Operation{OperationID: "getPolicyPack", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/policy-packs/{id}", Summary: "Get a policy pack", Security: httpserver.SecurityRequirement()}, h.getPack)
	huma.Register(api, huma.Operation{OperationID: "deletePolicyPack", Method: http.MethodDelete, Path: "/api/v1/tenants/{org}/policy-packs/{id}", Summary: "Delete a policy pack", Security: httpserver.SecurityRequirement()}, h.deletePack)
	huma.Register(api, huma.Operation{OperationID: "listPolicyPackAssignments", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/policy-packs/{id}/assignments", Summary: "List a policy pack's assignments", Security: httpserver.SecurityRequirement()}, h.listPackAssignments)
	huma.Register(api, huma.Operation{OperationID: "assignPolicyPack", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/policy-packs/{id}/assign", Summary: "Assign a policy pack to a clusterset|tenant|cluster", Security: httpserver.SecurityRequirement()}, h.assignPack)
	huma.Register(api, huma.Operation{OperationID: "unassignPolicyPack", Method: http.MethodDelete, Path: "/api/v1/tenants/{org}/policy-packs/{id}/assignments/{assignmentId}", Summary: "Remove a policy pack assignment", Security: httpserver.SecurityRequirement()}, h.unassignPack)
	huma.Register(api, huma.Operation{OperationID: "requestExemption", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/exemptions", Summary: "Request a time-boxed policy exemption", Security: httpserver.SecurityRequirement()}, h.requestExemption)
	huma.Register(api, huma.Operation{OperationID: "listExemptions", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/exemptions", Summary: "List exemptions", Security: httpserver.SecurityRequirement()}, h.listExemptions)
	huma.Register(api, huma.Operation{OperationID: "decideExemption", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/exemptions/{id}/decide", Summary: "Approve or reject a pending exemption", Security: httpserver.SecurityRequirement()}, h.decideExemption)
}

func (h *SemanticHandler) createPolicy(ctx context.Context, in *createPolicyInput) (*policyOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "policies.packs.manage")
	if err != nil {
		return nil, err
	}
	policy, err := h.semantic.svc.CreatePolicy(ctx, id.Subject, org.ID, in.Body.Name, in.Body.Target, in.Body.Engine, in.Body.Source)
	if err != nil {
		return nil, mapErr(err, nil)
	}
	out := &policyOutput{}
	out.Body.Policy = *policy
	return out, nil
}

type semanticPolicyListInput struct {
	Org    string `path:"org"`
	Limit  int    `query:"limit" minimum:"1" maximum:"100" default:"50"`
	Cursor string `query:"cursor" maxLength:"2048"`
}

type semanticPolicyListOutput struct {
	Body struct {
		Policies   []types.Policy `json:"policies"`
		NextCursor string         `json:"nextCursor,omitempty"`
	}
}

func (h *SemanticHandler) listPolicies(ctx context.Context, in *semanticPolicyListInput) (*semanticPolicyListOutput, error) {
	org, _, err := h.authorize(ctx, in.Org, "policies.packs.read")
	if err != nil {
		return nil, err
	}
	candidates, next, err := h.semantic.svc.store.listSemanticCandidates(ctx, h.semantic.svc.db.Pool, "policies", org.ID, "", in.Limit, in.Cursor)
	if err != nil {
		return nil, err
	}
	out := &semanticPolicyListOutput{}
	out.Body.Policies = []types.Policy{}
	for _, candidate := range candidates {
		out.Body.Policies = append(out.Body.Policies, candidate.(types.Policy))
	}
	out.Body.NextCursor = next
	return out, nil
}

func (h *SemanticHandler) getPolicy(ctx context.Context, in *policyIDInput) (*policyOutput, error) {
	org, _, err := h.authorize(ctx, in.Org, "policies.packs.read")
	if err != nil {
		return nil, err
	}
	policy, err := h.semantic.svc.GetPolicy(ctx, org.ID, in.ID)
	if err != nil {
		return nil, mapErr(err, ErrPolicyNotFound)
	}
	out := &policyOutput{}
	out.Body.Policy = *policy
	return out, nil
}

func (h *SemanticHandler) updatePolicy(ctx context.Context, in *updatePolicyInput) (*policyOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "policies.packs.manage")
	if err != nil {
		return nil, err
	}
	policy, err := h.semantic.svc.UpdatePolicy(ctx, id.Subject, org.ID, in.ID, in.Body.Name, in.Body.Target, in.Body.Source, in.Body.Enabled)
	if err != nil {
		return nil, mapErr(err, ErrPolicyNotFound)
	}
	out := &policyOutput{}
	out.Body.Policy = *policy
	return out, nil
}

func (h *SemanticHandler) deletePolicy(ctx context.Context, in *policyIDInput) (*struct{}, error) {
	org, id, err := h.authorize(ctx, in.Org, "policies.packs.manage")
	if err != nil {
		return nil, err
	}
	if err := h.semantic.svc.DeletePolicy(ctx, id.Subject, org.ID, in.ID); err != nil {
		return nil, mapErr(err, ErrPolicyNotFound)
	}
	return nil, nil
}

func (h *SemanticHandler) evaluate(ctx context.Context, in *evaluateInput) (*evaluateOutput, error) {
	action := authz.Action("organization.read")
	if in.Body.ClusterID == "" {
		// ORG_WIDE_RESOURCE_INSTANCE_CREATE: no target exists for an org-wide simulation.
		action = "resource_instances.create"
	}
	org, id, err := h.authorize(ctx, in.Org, action)
	if err != nil {
		return nil, err
	}
	if httpserver.InvalidText(in.Body.ItemID) || httpserver.InvalidText(in.Body.Version) || httpserver.InvalidText(in.Body.ClusterID) || httpserver.InvalidJSON(in.Body.Spec) {
		return nil, huma.Error400BadRequest("policy evaluation contains invalid text")
	}
	input := PreFlightInput{OrgID: org.ID, ItemID: in.Body.ItemID, Version: in.Body.Version, ClusterID: in.Body.ClusterID, Spec: in.Body.Spec, Requester: "user:" + id.Subject}
	if in.Body.ClusterID != "" {
		cluster, err := h.semantic.ResolveEvaluationCluster(ctx, h.subject(org, id), org.ID, in.Body.ClusterID)
		if err != nil {
			return nil, mapErr(err, nil)
		}
		input.ClusterLabels, input.ClusterDistribution = cluster.Labels, cluster.Distribution
	}
	decision, err := h.semantic.svc.PreFlight(ctx, input)
	if err != nil {
		return nil, mapErr(err, nil)
	}
	out := &evaluateOutput{}
	out.Body.Decision = *decision
	return out, nil
}

func (h *SemanticHandler) createPack(ctx context.Context, in *createPackInput) (*packOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "policies.packs.manage")
	if err != nil {
		return nil, err
	}
	pack, err := h.semantic.svc.CreatePolicyPack(ctx, id.Subject, org.ID, in.Body.Name, in.Body.Engine, in.Body.OCIRef, in.Body.Version, in.Body.Parameters, in.Body.Manifests)
	if err != nil {
		return nil, mapErr(err, nil)
	}
	out := &packOutput{}
	out.Body.Pack = *pack
	return out, nil
}

type semanticPackListOutput struct {
	Body struct {
		Packs      []types.PolicyPack `json:"packs"`
		NextCursor string             `json:"nextCursor,omitempty"`
	}
}

func (h *SemanticHandler) listPacks(ctx context.Context, in *semanticPolicyListInput) (*semanticPackListOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	packs, next, err := h.semantic.ListPacks(ctx, h.subject(org, id), org.ID, in.Limit, in.Cursor)
	if err != nil {
		return nil, err
	}
	out := &semanticPackListOutput{}
	out.Body.Packs, out.Body.NextCursor = packs, next
	return out, nil
}

func (h *SemanticHandler) getPack(ctx context.Context, in *packIDInput) (*packOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	pack, err := h.semantic.CheckPack(ctx, h.subject(org, id), org.ID, in.ID, "policies.packs.read")
	if err != nil {
		return nil, mapErr(err, ErrPackNotFound)
	}
	out := &packOutput{}
	out.Body.Pack = *pack
	return out, nil
}

func (h *SemanticHandler) deletePack(ctx context.Context, in *deletePackInput) (*struct{}, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.admin")
	if err != nil {
		return nil, err
	}
	if _, err := h.semantic.CheckPack(ctx, h.subject(org, id), org.ID, in.ID, "policies.packs.manage"); err != nil {
		return nil, mapErr(err, ErrPackNotFound)
	}
	err = h.semantic.svc.DeletePolicyPack(ctx, id.Subject, org.ID, in.ID, in.Force)
	var dependency *DependencyError
	if errors.As(err, &dependency) {
		return nil, huma.Error409Conflict("policy pack has active assignments; unassign first or re-issue with force=true", &huma.ErrorDetail{Message: "active assignments", Location: "query.force", Value: dependency.Assignments})
	}
	if err != nil {
		return nil, mapErr(err, ErrPackNotFound)
	}
	return nil, nil
}

type semanticAssignmentListInput struct {
	Org    string `path:"org"`
	ID     string `path:"id"`
	Limit  int    `query:"limit" minimum:"1" maximum:"100" default:"50"`
	Cursor string `query:"cursor" maxLength:"2048"`
}

type semanticAssignmentListOutput struct {
	Body struct {
		Assignments []types.PolicyAssignment `json:"assignments"`
		NextCursor  string                   `json:"nextCursor,omitempty"`
	}
}

func (h *SemanticHandler) listPackAssignments(ctx context.Context, in *semanticAssignmentListInput) (*semanticAssignmentListOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if _, err := h.semantic.CheckPack(ctx, h.subject(org, id), org.ID, in.ID, "policies.packs.manage"); err != nil {
		return nil, mapErr(err, ErrPackNotFound)
	}
	candidates, next, err := h.semantic.svc.store.listSemanticCandidates(ctx, h.semantic.svc.db.Pool, "policy_assignments", org.ID, in.ID, in.Limit, in.Cursor)
	if err != nil {
		return nil, err
	}
	out := &semanticAssignmentListOutput{}
	for _, candidate := range candidates {
		out.Body.Assignments = append(out.Body.Assignments, candidate.(types.PolicyAssignment))
	}
	out.Body.NextCursor = next
	return out, nil
}

func (h *SemanticHandler) assignPack(ctx context.Context, in *assignPackInput) (*assignPackOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if _, err := h.semantic.CheckPack(ctx, h.subject(org, id), org.ID, in.ID, "policies.packs.manage"); err != nil {
		return nil, mapErr(err, ErrPackNotFound)
	}
	assignment, err := h.semantic.svc.Assign(ctx, id.Subject, org.ID, in.ID, in.Body.TargetType, in.Body.TargetID)
	if err != nil {
		return nil, mapErr(err, ErrPackNotFound)
	}
	out := &assignPackOutput{}
	out.Body.Assignment = *assignment
	return out, nil
}

func (h *SemanticHandler) unassignPack(ctx context.Context, in *unassignPackInput) (*struct{}, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if _, err := h.semantic.CheckPack(ctx, h.subject(org, id), org.ID, in.ID, "policies.packs.manage"); err != nil {
		return nil, mapErr(err, ErrPackNotFound)
	}
	if err := h.semantic.svc.Unassign(ctx, id.Subject, org.ID, in.ID, in.AssignmentID); err != nil {
		return nil, mapErr(err, ErrAssignmentNotFound)
	}
	return nil, nil
}

func (h *SemanticHandler) requestExemption(ctx context.Context, in *requestExemptionInput) (*exemptionOutput, error) {
	// ORG_WIDE_RESOURCE_INSTANCE_CREATE: current exemptions cover all policy violations in the org.
	org, id, err := h.authorize(ctx, in.Org, "resource_instances.create")
	if err != nil {
		return nil, err
	}
	if httpserver.InvalidText(in.Body.PolicyID) || httpserver.InvalidText(in.Body.Reason) || httpserver.InvalidJSON(in.Body.Scope) {
		return nil, huma.Error400BadRequest("exemption contains invalid text")
	}
	exemption, err := h.semantic.svc.RequestExemption(ctx, id.Subject, org.ID, in.Body.PolicyID, in.Body.Scope, in.Body.Reason, in.Body.ExpiresAt)
	if err != nil {
		return nil, mapErr(err, ErrPolicyNotFound)
	}
	out := &exemptionOutput{}
	out.Body.Exemption = *exemption
	return out, nil
}

type semanticExemptionListOutput struct {
	Body struct {
		Exemptions []types.Exemption `json:"exemptions"`
		NextCursor string            `json:"nextCursor,omitempty"`
	}
}

func (h *SemanticHandler) listExemptions(ctx context.Context, in *semanticPolicyListInput) (*semanticExemptionListOutput, error) {
	org, _, err := h.authorize(ctx, in.Org, "policies.packs.read")
	if err != nil {
		return nil, err
	}
	candidates, next, err := h.semantic.svc.store.listSemanticCandidates(ctx, h.semantic.svc.db.Pool, "exemptions", org.ID, "", in.Limit, in.Cursor)
	if err != nil {
		return nil, err
	}
	out := &semanticExemptionListOutput{}
	for _, candidate := range candidates {
		out.Body.Exemptions = append(out.Body.Exemptions, candidate.(types.Exemption))
	}
	out.Body.NextCursor = next
	return out, nil
}

func (h *SemanticHandler) decideExemption(ctx context.Context, in *decideExemptionInput) (*exemptionOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "policies.packs.manage")
	if err != nil {
		return nil, err
	}
	exemption, err := h.semantic.svc.DecideExemption(ctx, id.Subject, org.ID, in.ID, in.Body.Approve)
	if err != nil {
		return nil, mapErr(err, ErrExemptionNotFound)
	}
	out := &exemptionOutput{}
	out.Body.Exemption = *exemption
	return out, nil
}
