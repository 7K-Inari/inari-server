package verification

import (
	"context"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
)

func (h *SemanticHandler) RegisterRoutes(api huma.API) {
	registerRoute(api, huma.Operation{OperationID: "previewVerificationSuite", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/verification-suites/preview", Summary: "Cryptographically preview a platform suite release"}, h.previewSuite)
	registerRoute(api, huma.Operation{OperationID: "createVerificationSuite", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/verification-suites", Summary: "Import an exact verified suite release"}, h.createSuite)
	registerRoute(api, huma.Operation{OperationID: "listVerificationSuites", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/verification-suites", Summary: "List admitted suite releases"}, h.listSuites)
	registerRoute(api, huma.Operation{OperationID: "getVerificationEnvironment", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/verification-environments/{targetId}", Summary: "Get target verification environment policy"}, h.getEnvironment)
	registerRoute(api, huma.Operation{OperationID: "putVerificationEnvironment", Method: http.MethodPut, Path: "/api/v1/tenants/{org}/verification-environments/{targetId}", Summary: "Set target verification environment policy"}, h.putEnvironment)
	registerRoute(api, huma.Operation{OperationID: "previewVerificationGrant", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/verification-environments/{id}/grants/preview", Summary: "Preview exact suite digest and profile grant"}, h.previewGrant)
	registerRoute(api, huma.Operation{OperationID: "createVerificationGrant", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/verification-environments/{id}/grants", Summary: "Create or revise exact suite grant"}, h.createGrant)
	registerRoute(api, huma.Operation{OperationID: "revokeVerificationGrant", Method: http.MethodDelete, Path: "/api/v1/tenants/{org}/verification-grants/{id}", Summary: "Revoke new runs and evidence for a suite grant"}, h.revokeGrant)
	registerRoute(api, huma.Operation{OperationID: "getInstanceVerification", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/instances/{id}/verification", Summary: "Get instance verification policy and status"}, h.getVerification)
	registerRoute(api, huma.Operation{OperationID: "previewInstanceVerification", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/instances/{id}/verification/preview", Summary: "Preview effective verification policy without side effects"}, h.previewPolicy)
	registerRoute(api, huma.Operation{OperationID: "putInstanceVerification", Method: http.MethodPut, Path: "/api/v1/tenants/{org}/instances/{id}/verification", Summary: "Save a verified team policy revision"}, h.putPolicy)
	registerRoute(api, huma.Operation{OperationID: "disableInstanceVerification", Method: http.MethodDelete, Path: "/api/v1/tenants/{org}/instances/{id}/verification", Summary: "Disable future verification triggers"}, h.disablePolicy)
	registerRoute(api, huma.Operation{OperationID: "createInstanceVerificationRun", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/instances/{id}/verification/runs", Summary: "Dry-run or request an exact manual verification run"}, h.createRun)
	registerRoute(api, huma.Operation{OperationID: "listInstanceVerificationRuns", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/instances/{id}/verification/runs", Summary: "List verification run history"}, h.listRuns)
	registerRoute(api, huma.Operation{OperationID: "getInstanceVerificationRun", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/instances/{id}/verification/runs/{runId}", Summary: "Get verification run details"}, h.getRun)
	registerRoute(api, huma.Operation{OperationID: "retryInstanceVerificationRun", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/instances/{id}/verification/runs/{runId}/retry", Summary: "Retry a failed verification attempt after revalidation"}, h.retryRun)
	registerRoute(api, huma.Operation{OperationID: "getInstancePromotionPolicy", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/instances/{id}/promotion-policy", Summary: "Get linked promotion verification policy"}, h.getPromotionPolicy)
	registerRoute(api, huma.Operation{OperationID: "putInstancePromotionPolicy", Method: http.MethodPut, Path: "/api/v1/tenants/{org}/instances/{id}/promotion-policy", Summary: "Set linked promotion verification policy"}, h.putPromotionPolicy)
	registerRoute(api, huma.Operation{OperationID: "previewInstancePromotion", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/instances/{id}/promotion/preview", Summary: "Preview exact promotion evidence gates"}, h.previewPromotion)
	registerRoute(api, huma.Operation{OperationID: "promoteInstance", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/instances/{id}/promote", Summary: "Explicitly promote an exact verified application version"}, h.promote)
}

func (h *SemanticHandler) previewSuite(ctx context.Context, in *suiteInput) (*suiteOutput, error) {
	org, _, err := h.authorize(ctx, in.Org, "verification.suites.manage", false)
	if err != nil {
		return nil, err
	}
	in.Body.OrgID = org.ID
	preview, err := h.svc.PreviewSuite(ctx, in.Body)
	if err != nil {
		return nil, verificationHTTPError(err)
	}
	return &suiteOutput{Body: *preview}, nil
}

func (h *SemanticHandler) createSuite(ctx context.Context, in *suiteInput) (*suiteOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "verification.suites.manage", true)
	if err != nil {
		return nil, err
	}
	in.Body.OrgID = org.ID
	release, err := h.svc.CreateSuiteRelease(ctx, "user:"+id.Subject, in.Body)
	if err != nil {
		return nil, verificationHTTPError(err)
	}
	return &suiteOutput{Body: SuitePreview{Release: release, Gate: h.svc.GateStatus(), SideEffectsPerformed: 0}}, nil
}

type semanticSuiteListInput struct {
	Org    string `path:"org"`
	Limit  int    `query:"limit" minimum:"1" maximum:"100" default:"50"`
	Cursor string `query:"cursor" maxLength:"2048"`
}

type semanticSuiteListOutput struct {
	Body struct {
		Suites     []SuiteRelease `json:"suites"`
		NextCursor string         `json:"nextCursor,omitempty"`
	}
}

func (h *SemanticHandler) listSuites(ctx context.Context, in *semanticSuiteListInput) (*semanticSuiteListOutput, error) {
	org, _, err := h.authorize(ctx, in.Org, "verification.suites.read", false)
	if err != nil {
		return nil, err
	}
	suites, next, err := h.svc.store.ListSemanticSuites(ctx, h.svc.db.Pool, org.ID, in.Limit, in.Cursor)
	if errors.Is(err, errSemanticVerificationCursor) {
		return nil, huma.Error400BadRequest("cursor is invalid or does not match the suite query")
	}
	if err != nil {
		return nil, verificationHTTPError(err)
	}
	out := &semanticSuiteListOutput{}
	out.Body.Suites, out.Body.NextCursor = suites, next
	return out, nil
}

func (h *SemanticHandler) getEnvironment(ctx context.Context, in *environmentGetInput) (*environmentOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read", false)
	if err != nil {
		return nil, err
	}
	if err := h.checkTarget(ctx, org, id, in.TargetID, "resource_targets.read"); err != nil {
		return nil, verificationHTTPError(err)
	}
	policy, err := h.svc.GetEnvironmentPolicy(ctx, org.ID, in.TargetID)
	if err != nil {
		return nil, verificationHTTPError(err)
	}
	return &environmentOutput{Body: *policy}, nil
}

func (h *SemanticHandler) putEnvironment(ctx context.Context, in *environmentInput) (*environmentOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read", true)
	if err != nil {
		return nil, err
	}
	if err := h.checkTarget(ctx, org, id, in.TargetID, "resource_targets.manage"); err != nil {
		return nil, verificationHTTPError(err)
	}
	in.Body.OrgID, in.Body.TargetID = org.ID, in.TargetID
	policy, err := h.svc.PutEnvironmentPolicy(ctx, "user:"+id.Subject, &in.Body)
	if err != nil {
		return nil, verificationHTTPError(err)
	}
	return &environmentOutput{Body: *policy}, nil
}

func (h *SemanticHandler) previewGrant(ctx context.Context, in *grantInput) (*grantOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read", false)
	if err != nil {
		return nil, err
	}
	if err := h.checkEnvironment(ctx, org, id, in.ID, "resource_targets.manage"); err != nil {
		return nil, verificationHTTPError(err)
	}
	in.Body.OrgID, in.Body.EnvironmentPolicyID = org.ID, in.ID
	preview, err := h.svc.PreviewGrant(ctx, org.ID, in.ID, &in.Body)
	if err != nil {
		return nil, verificationHTTPError(err)
	}
	return &grantOutput{Body: *preview}, nil
}

func (h *SemanticHandler) createGrant(ctx context.Context, in *grantInput) (*grantCreateOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read", true)
	if err != nil {
		return nil, err
	}
	if err := h.checkEnvironment(ctx, org, id, in.ID, "resource_targets.manage"); err != nil {
		return nil, verificationHTTPError(err)
	}
	in.Body.OrgID, in.Body.EnvironmentPolicyID = org.ID, in.ID
	grant, err := h.svc.PutGrant(ctx, "user:"+id.Subject, &in.Body)
	if err != nil {
		return nil, verificationHTTPError(err)
	}
	return &grantCreateOutput{Body: *grant}, nil
}

func (h *SemanticHandler) revokeGrant(ctx context.Context, in *grantRevokeInput) (*verificationGrantStatusOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read", true)
	if err != nil {
		return nil, err
	}
	if err := h.checkGrant(ctx, org, id, in.ID, "resource_targets.manage"); err != nil {
		return nil, verificationHTTPError(err)
	}
	if err := h.svc.RevokeGrant(ctx, org.ID, "user:"+id.Subject, in.ID); err != nil {
		return nil, verificationHTTPError(err)
	}
	out := &verificationGrantStatusOutput{}
	out.Body.Status = "revoked"
	return out, nil
}

func (h *SemanticHandler) getVerification(ctx context.Context, in *instanceInput) (*verificationOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read", false)
	if err != nil {
		return nil, err
	}
	if err := h.checkInstance(ctx, org, id, in.ID, "resource_instances.read"); err != nil {
		return nil, verificationHTTPError(err)
	}
	view, err := h.svc.GetVerification(ctx, org.ID, in.ID)
	if err != nil {
		return nil, verificationHTTPError(err)
	}
	return &verificationOutput{Body: *view}, nil
}

func (h *SemanticHandler) previewPolicy(ctx context.Context, in *policyInput) (*policyOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read", true)
	if err != nil {
		return nil, err
	}
	if err := h.checkInstance(ctx, org, id, in.ID, "resource_instances.update"); err != nil {
		return nil, verificationHTTPError(err)
	}
	in.Body.OrgID, in.Body.InstanceID = org.ID, in.ID
	preview, err := h.svc.PreviewPolicy(ctx, org.ID, "user:"+id.Subject, &in.Body)
	if err != nil {
		return nil, verificationHTTPError(err)
	}
	return &policyOutput{Body: *preview}, nil
}

func (h *SemanticHandler) putPolicy(ctx context.Context, in *policyInput) (*policyCreateOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read", true)
	if err != nil {
		return nil, err
	}
	if err := h.checkInstance(ctx, org, id, in.ID, "resource_instances.update"); err != nil {
		return nil, verificationHTTPError(err)
	}
	in.Body.OrgID, in.Body.InstanceID = org.ID, in.ID
	policy, err := h.svc.PutPolicy(ctx, org.ID, "user:"+id.Subject, &in.Body)
	if err != nil {
		return nil, verificationHTTPError(err)
	}
	return &policyCreateOutput{Body: *policy}, nil
}

func (h *SemanticHandler) disablePolicy(ctx context.Context, in *instanceInput) (*policyCreateOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read", true)
	if err != nil {
		return nil, err
	}
	if err := h.checkInstance(ctx, org, id, in.ID, "resource_instances.update"); err != nil {
		return nil, verificationHTTPError(err)
	}
	policy, err := h.svc.DisablePolicy(ctx, org.ID, "user:"+id.Subject, in.ID)
	if err != nil {
		return nil, verificationHTTPError(err)
	}
	return &policyCreateOutput{Body: *policy}, nil
}

func (h *SemanticHandler) createRun(ctx context.Context, in *runInput) (*runOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read", true)
	if err != nil {
		return nil, err
	}
	if err := h.checkInstance(ctx, org, id, in.ID, "resource_instances.update"); err != nil {
		return nil, verificationHTTPError(err)
	}
	out := &runOutput{}
	if in.Body.DryRun {
		preview, err := h.svc.PreviewManualRun(ctx, org.ID, "user:"+id.Subject, in.ID, in.Body.IdempotencyKey)
		out.Body.Preview = preview
		return out, verificationHTTPError(err)
	}
	run, err := h.svc.CreateManualRun(ctx, org.ID, "user:"+id.Subject, in.ID, in.Body.IdempotencyKey)
	out.Body.Run = run
	return out, verificationHTTPError(err)
}

type semanticRunListInput struct {
	Org    string `path:"org"`
	ID     string `path:"id"`
	Limit  int    `query:"limit" minimum:"1" maximum:"200" default:"50"`
	Cursor string `query:"cursor" maxLength:"2048"`
}

type semanticRunListOutput struct {
	Body struct {
		Runs       []Run  `json:"runs"`
		NextCursor string `json:"nextCursor,omitempty"`
	}
}

func (h *SemanticHandler) listRuns(ctx context.Context, in *semanticRunListInput) (*semanticRunListOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read", false)
	if err != nil {
		return nil, err
	}
	if err := h.checkInstance(ctx, org, id, in.ID, "resource_instances.read"); err != nil {
		return nil, verificationHTTPError(err)
	}
	runs, next, err := h.svc.store.ListSemanticRuns(ctx, h.svc.db.Pool, org.ID, in.ID, in.Limit, in.Cursor)
	if err != nil {
		return nil, verificationHTTPError(err)
	}
	out := &semanticRunListOutput{}
	out.Body.Runs, out.Body.NextCursor = runs, next
	return out, nil
}

func (h *SemanticHandler) getRun(ctx context.Context, in *runGetInput) (*runDetailOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read", false)
	if err != nil {
		return nil, err
	}
	if err := h.checkInstance(ctx, org, id, in.ID, "resource_instances.read"); err != nil {
		return nil, verificationHTTPError(err)
	}
	run, err := h.svc.GetRun(ctx, org.ID, in.ID, in.RunID, "user:"+id.Subject)
	if err != nil {
		return nil, verificationHTTPError(err)
	}
	return &runDetailOutput{Body: *run}, nil
}

func (h *SemanticHandler) retryRun(ctx context.Context, in *runGetInput) (*runDetailOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read", true)
	if err != nil {
		return nil, err
	}
	if err := h.checkInstance(ctx, org, id, in.ID, "resource_instances.update"); err != nil {
		return nil, verificationHTTPError(err)
	}
	run, err := h.svc.RetryRun(ctx, org.ID, "user:"+id.Subject, in.ID, in.RunID)
	if err != nil {
		return nil, verificationHTTPError(err)
	}
	return &runDetailOutput{Body: *run}, nil
}

func (h *SemanticHandler) getPromotionPolicy(ctx context.Context, in *instanceInput) (*promotionPolicyOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read", false)
	if err != nil {
		return nil, err
	}
	if err := h.checkInstance(ctx, org, id, in.ID, "resource_instances.read"); err != nil {
		return nil, verificationHTTPError(err)
	}
	policy, err := h.svc.GetPromotionPolicy(ctx, org.ID, in.ID)
	if errors.Is(err, ErrNotFound) {
		return &promotionPolicyOutput{}, nil
	}
	if err != nil {
		return nil, verificationHTTPError(err)
	}
	out := &promotionPolicyOutput{}
	out.Body.Policy = policy
	return out, nil
}

func (h *SemanticHandler) putPromotionPolicy(ctx context.Context, in *promotionPolicyInput) (*promotionPolicyOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read", true)
	if err != nil {
		return nil, err
	}
	if err := h.checkInstance(ctx, org, id, in.ID, "resource_instances.update"); err != nil {
		return nil, verificationHTTPError(err)
	}
	in.Body.OrgID, in.Body.TargetInstanceID = org.ID, in.ID
	policy, err := h.svc.PutPromotionPolicy(ctx, org.ID, "user:"+id.Subject, &in.Body)
	if err != nil {
		return nil, verificationHTTPError(err)
	}
	out := &promotionPolicyOutput{}
	out.Body.Policy = policy
	return out, nil
}

func (h *SemanticHandler) previewPromotion(ctx context.Context, in *promotionInput) (*promotionPreviewOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read", true)
	if err != nil {
		return nil, err
	}
	if err := h.checkInstance(ctx, org, id, in.ID, "resource_instances.update"); err != nil {
		return nil, verificationHTTPError(err)
	}
	preview, err := h.svc.PreviewPromotion(ctx, org.ID, in.ID, in.Body.ToVersion, in.Body.ToDigest)
	if err != nil {
		return nil, verificationHTTPError(err)
	}
	return &promotionPreviewOutput{Body: *preview}, nil
}

func (h *SemanticHandler) promote(ctx context.Context, in *promotionInput) (*promotionOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read", true)
	if err != nil {
		return nil, err
	}
	if err := h.checkInstance(ctx, org, id, in.ID, "resource_instances.update"); err != nil {
		return nil, verificationHTTPError(err)
	}
	deploy, err := h.svc.Promote(ctx, org.ID, in.ID, in.Body.ToVersion, in.Body.ToDigest, in.Body.RepoID, "user:"+id.Subject)
	if err != nil {
		return nil, verificationHTTPError(err)
	}
	out := &promotionOutput{}
	out.Body.Deploy = *deploy
	return out, nil
}
