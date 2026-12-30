// Approval-decision resume: consumes approval.decided outbox events and, on
// approval, resumes the gated deploy/upgrade with the stored request
// context (plan §5.2 Approvals ↔ Orchestrator coupling, M3). The resumed
// apply runs as control-plane automation impersonating the tenant-scoped
// virtual user, so the audit trail records both identities (§5.4).
package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"github.com/7K-Inari/inari-server/internal/artifactadmission"
	"github.com/7K-Inari/inari-server/internal/impersonation"
	"github.com/7K-Inari/inari-server/internal/resourcetargets"
	"github.com/7K-Inari/inari-server/internal/types"
)

// ApprovalLoader loads a decided approval request (approvals.Service seam).
type ApprovalLoader interface {
	Get(ctx context.Context, orgID, approvalID string) (*types.ApprovalRequest, error)
}

// ResumeHandler implements audit.Handler for EventApprovalDecided. On
// "approved" it re-enters the deploy path with the request context stored
// at gate time; rejected requests are terminal (the requester is notified
// via the Notifications module).
type ResumeHandler struct {
	svc       *Service
	approvals ApprovalLoader
	log       *slog.Logger
}

func NewResumeHandler(svc *Service, approvals ApprovalLoader, log *slog.Logger) *ResumeHandler {
	if log == nil {
		log = slog.Default()
	}
	return &ResumeHandler{svc: svc, approvals: approvals, log: log}
}

func (h *ResumeHandler) EventTypes() []string { return []string{types.EventApprovalDecided} }

func (h *ResumeHandler) denyTarget(ctx context.Context, req *types.ApprovalRequest) error {
	if err := h.svc.auditTargetDenial(ctx, req.OrgID, req.Requester, req.ClusterID); err != nil {
		return err
	}
	h.log.Warn("orchestrator: resumed request blocked by target authorization", "approval", req.ID, "cluster", req.ClusterID)
	return nil
}

// terminalAdmissionDenial records permanent trust/evidence failures exactly
// where approval resume stops. Temporary verification outages return false so
// the caller preserves outbox retry semantics.
func (h *ResumeHandler) terminalAdmissionDenial(ctx context.Context, req *types.ApprovalRequest, applyErr error) (bool, error) {
	var admissionErr *artifactadmission.Error
	if !errors.As(applyErr, &admissionErr) || admissionErr.Temporary {
		return false, nil
	}
	payload := map[string]string{
		"code": admissionErr.Code, "itemId": req.ItemID, "version": req.Version, "clusterId": req.ClusterID,
	}
	if req.InstanceID != "" {
		payload["instanceId"] = req.InstanceID
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return true, fmt.Errorf("orchestrator: marshal admission denial audit: %w", err)
	}
	event := &types.AuditEvent{
		OrgID: req.OrgID, Actor: impersonation.SystemActor("approvals"), Action: "deploy.admission_denied",
		ObjectType: "approval_request", ObjectID: req.ID, Payload: raw,
	}
	if err := impersonation.Record(ctx, h.svc.audit, h.svc.db.Pool, event); err != nil {
		return true, fmt.Errorf("orchestrator: record admission denial for approval %s: %w", req.ID, err)
	}
	h.log.Warn("orchestrator: resumed deploy blocked by artifact admission", "approval", req.ID, "code", admissionErr.Code)
	return true, nil
}

func (h *ResumeHandler) Handle(ctx context.Context, ev *types.OutboxEvent) error {
	var p types.ApprovalPayload
	if err := json.Unmarshal(ev.Payload, &p); err != nil {
		return fmt.Errorf("orchestrator: resume: payload: %w", err)
	}
	if p.State != types.ApprovalStateApproved {
		return nil
	}
	req, err := h.approvals.Get(ctx, p.OrgID, p.ApprovalID)
	if err != nil {
		return fmt.Errorf("orchestrator: resume: load approval %s: %w", p.ApprovalID, err)
	}
	// Double-audit: the real actor is the approvals automation; the
	// impersonated identity is the tenant-scoped virtual user (§5.4).
	ctx = impersonation.WithImpersonator(ctx, impersonation.VirtualUser(req.OrgID))
	// Instance mutation approvals (edit spec / undeploy) resume on their
	// own paths — never as deploys.
	switch req.Action {
	case GateActionInstanceUpdate:
		err := h.svc.UpdateSpecResumeAs(ctx, req.OrgID, req.InstanceID, req.Spec, impersonation.SystemActor("approvals"), req.Requester, req.ArtifactDigest)
		if terminalTargetError(err) {
			return h.denyTarget(ctx, req)
		}
		if err != nil {
			terminal, denialErr := h.terminalAdmissionDenial(ctx, req, err)
			if denialErr != nil {
				return denialErr
			}
			if terminal {
				return nil
			}
			return fmt.Errorf("orchestrator: resume update approval %s: %w", p.ApprovalID, err)
		}
		h.log.Info("orchestrator: approval-gated spec update resumed", "approval", p.ApprovalID, "instance", req.InstanceID)
		return nil
	case GateActionInstanceDelete:
		err := h.svc.DeleteInstanceResumeAs(ctx, req.OrgID, req.InstanceID, impersonation.SystemActor("approvals"), req.Requester)
		if terminalTargetError(err) {
			return h.denyTarget(ctx, req)
		}
		if err != nil {
			return fmt.Errorf("orchestrator: resume delete approval %s: %w", p.ApprovalID, err)
		}
		h.log.Info("orchestrator: approval-gated instance delete resumed", "approval", p.ApprovalID, "instance", req.InstanceID)
		return nil
	}
	// Lifecycle approvals (tenant decommission, zone lifecycle) are not
	// deploy resumes — they carry no catalog item and are handled by the
	// tenancy deletion resume handler. Treating them as deploys poisons
	// the outbox event and blocks the deletion handler behind it (live
	// finding, 2026-09-13: approval.decided dead-lettered with
	// "catalog: item not found", teardown stalled).
	if req.Action != "" || req.ItemID == "" {
		h.log.Debug("orchestrator: resume: skipping lifecycle approval", "approval", p.ApprovalID, "action", req.Action)
		return nil
	}
	if err := h.svc.authorizeApprovalResume(ctx, req); terminalTargetError(err) {
		return h.denyTarget(ctx, req)
	} else if err != nil {
		return fmt.Errorf("orchestrator: resume operation permission check: %w", err)
	}
	deploy := DeployRequest{
		OrgID: req.OrgID, ClusterID: req.ClusterID, ItemID: req.ItemID,
		Version: req.Version, Channel: req.Channel, Name: req.Name,
		Namespace: req.Namespace, OwnerTeam: req.OwnerTeam,
		Spec: req.Spec, Requester: impersonation.SystemActor("approvals"),
		RepoID: req.RepoID, ArtifactDigest: req.ArtifactDigest, DeploymentPlanID: req.DeploymentPlanID,
	}
	item, err := h.svc.catalog.GetItemByID(ctx, req.ItemID)
	if err != nil {
		return fmt.Errorf("orchestrator: resume: item %s: %w", req.ItemID, err)
	}
	// Re-run request-time policy: a policy created or tightened between the
	// approval request and the decision must still gate the resumed deploy.
	cluster, err := h.svc.resolveDeploymentClusterForCreate(ctx, req.OrgID, req.ClusterID, req.Requester, req.InstanceID == "")
	if terminalTargetError(err) {
		return h.denyTarget(ctx, req)
	}
	if err != nil {
		return fmt.Errorf("orchestrator: resume: cluster %s: %w", req.ClusterID, err)
	}
	if err := h.svc.preFlight(ctx, PolicyInput{
		OrgID: req.OrgID, ItemID: req.ItemID, Version: req.Version,
		ClusterID: req.ClusterID, Spec: req.Spec, Requester: deploy.Requester,
		ClusterLabels: cluster.Labels, ClusterDistribution: cluster.Distribution,
	}); err != nil {
		var pv *PolicyViolationError
		if errors.As(err, &pv) {
			// Terminal block: do not retry the outbox event forever.
			h.log.Warn("orchestrator: resumed deploy blocked by policy",
				"approval", p.ApprovalID, "violations", pv.Decision.Violations)
			return nil
		}
		return fmt.Errorf("orchestrator: resume: preflight: %w", err)
	}
	if req.DeploymentPlanID != "" {
		if h.svc.deploymentPlans == nil {
			return fmt.Errorf("orchestrator: deployment plan approval handler is not configured")
		}
		if err := h.svc.deploymentPlans.RevalidateApprovedExecution(ctx, req.OrgID, req.DeploymentPlanID, req.Requester); err != nil {
			var targetAuthorization *resourcetargets.AuthorizationError
			if artifactadmission.IsTemporary(err) || errors.As(err, &targetAuthorization) {
				return fmt.Errorf("orchestrator: temporary deployment plan revalidation failure: %w", err)
			}
			return h.denyTarget(ctx, req)
		}
	}
	var res *DeployResult
	var applyErr error
	if req.InstanceID != "" {
		existing, err := h.svc.instances.Get(ctx, h.svc.db.Pool, req.InstanceID)
		if err != nil {
			return fmt.Errorf("orchestrator: resume: instance %s: %w", req.InstanceID, err)
		}
		res, applyErr = h.svc.apply(ctx, deploy, item, req.Version, existing)
	} else {
		res, applyErr = h.svc.apply(ctx, deploy, item, req.Version, nil)
	}
	if applyErr != nil {
		if errors.Is(applyErr, ErrInstanceExists) {
			// Deployed meanwhile (e.g. duplicate delivery) — reconcile the plan
			// when the deterministic instance ID is known, then acknowledge.
			if req.DeploymentPlanID != "" && req.Name != "" && h.svc.deploymentPlans != nil {
				if err := h.svc.deploymentPlans.LinkApprovedExecution(ctx, req.OrgID, req.DeploymentPlanID, &DeployResult{InstanceID: req.Name, Version: req.Version, Status: string(types.InstanceStateDeploying)}); err != nil {
					return fmt.Errorf("orchestrator: link existing approved deployment plan %s: %w", req.DeploymentPlanID, err)
				}
			}
			h.log.Info("orchestrator: resume skipped, instance exists", "approval", p.ApprovalID)
			return nil
		}
		terminal, denialErr := h.terminalAdmissionDenial(ctx, req, applyErr)
		if denialErr != nil {
			return denialErr
		}
		if terminal {
			return nil
		}
		return fmt.Errorf("orchestrator: resume approval %s: %w", p.ApprovalID, applyErr)
	}
	if req.DeploymentPlanID != "" {
		if err := h.svc.deploymentPlans.LinkApprovedExecution(ctx, req.OrgID, req.DeploymentPlanID, res); err != nil {
			return fmt.Errorf("orchestrator: link approved deployment plan %s: %w", req.DeploymentPlanID, err)
		}
	}
	h.log.Info("orchestrator: approval-gated deploy resumed",
		"approval", p.ApprovalID, "instance", res.InstanceID, "status", res.Status)
	return nil
}
