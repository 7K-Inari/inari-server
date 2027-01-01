package adoption

import (
	"strings"

	"github.com/7K-Inari/inari-server/internal/types"
)

// AuditClassification describes the independent facts one audit row can prove.
type AuditClassification struct {
	UserActivity     bool
	ManagedOperation bool
	Feature          string
	ClusterID        string
	QuarantineReason string
}

var meaningfulReadOperations = map[string]struct{}{
	"listCatalog": {}, "getCatalogItem": {}, "getSourceCatalogItem": {},
	"listTemplates": {}, "getTemplate": {}, "getSourceTemplate": {},
}

// userWriteActions is a positive registry. Unknown and newly introduced audit
// actions are ignored until their writer and attribution semantics are reviewed.
var userWriteActions = map[string]struct{}{
	"tenant.created": {}, "tenant.decommission_requested": {}, "organization.updated": {},
	"team.created": {}, "team.updated": {}, "team.deleted": {},
	"membership.added": {}, "membership.removed": {}, "member.removed": {}, "member.added": {},
	"role.created": {}, "role.updated": {}, "role.deleted": {}, "rbac.mappings.updated": {},
	"idp.broker.created": {}, "idp.broker.updated": {}, "idp.broker.deleted": {},
	"identity.client.created": {}, "identity.client.updated": {}, "identity.client.disabled": {}, "identity.client.secret_rotated": {},
	"cluster.created": {}, "cluster.baseline_rebound": {}, "registration-token.issued": {}, "token.revoked": {},
	"cluster.approved": {}, "cluster.revoked": {}, "cluster.deleted": {}, "cluster.cordoned": {}, "cluster.uncordoned": {}, "cluster.decommissioned": {},
	"catalog.pin_set": {}, "catalog.pin_removed": {}, "catalog.visibility.changed": {},
	"deploy.requested": {}, "instance.deleted": {}, "git.config_set": {}, "gitrepo.registered": {},
	"gitrepo.updated": {}, "gitrepo.unregistered": {},
	"addon.adopted": {}, "addon.updated": {}, "addon.prune_enabled": {}, "addon.deleted": {},
	"iam.apply": {}, "user_git.connected": {}, "user_git.disconnected": {},
	"approval.requested": {}, "approval.cancelled": {}, "approval.approved": {}, "approval.rejected": {}, "approvals.config.updated": {},
	"rollout.created": {}, "rollout.started": {}, "rollout.paused": {}, "rollout.resumed": {}, "rollout.completed": {}, "rollout.failed": {}, "rollout.rolled_back": {},
	"cluster_set.created": {}, "cluster_set.deleted": {}, "agent_channel.set": {},
	"policy.created": {}, "policy.updated": {}, "policy.deleted": {},
	"policy_pack.created": {}, "policy_pack.assigned": {}, "policy_pack.unassigned": {}, "policy_pack.deleted": {},
	"exemption.requested": {}, "exemption.approved": {}, "exemption.rejected": {},
	"cloud_account.registered": {}, "cloud_account.validated": {}, "cloud_account.deregistered": {},
	"notification_endpoint.created": {}, "notification_endpoint.updated": {}, "notification_endpoint.deleted": {}, "notification_endpoint.tested": {},
	"extension.registered": {}, "extension.unregistered": {}, "extension.state_changed": {}, "extension.ui_registered": {}, "extension.ui_unregistered": {},
	"extension.identity.provisioned": {}, "extension.identity.secret_rotated": {}, "extension.identity.disabled": {},
	"featureflags.set": {}, "featureflags.cleared": {},
	"secretstore.created": {}, "secretstore.updated": {}, "secretstore.deleted": {},
	"resource_target.created": {}, "resource_target.updated": {}, "resource_target.deleted": {}, "resource_target.grants_updated": {},
	"scaffold.run_created": {}, "scaffold.run_retried": {}, "scaffold.run_cancelled": {}, "scaffold.run_resumed": {}, "scaffold.step_updated": {}, "scaffold.approval_requested": {},
	"tenant_zone.requested": {}, "tenant_zone.step_updated": {},
	"rice.proposal_created": {}, "rice.draft_updated": {}, "rice.reach_refreshed": {}, "rice.scores_updated": {}, "rice.finalized": {},
}

// IsMeaningfulReadOperation reports whether an operation is in the approved read registry.
func IsMeaningfulReadOperation(operation string) bool {
	_, ok := meaningfulReadOperations[operation]
	return ok
}

// ClassifyAuditEvent applies the versioned positive source registry.
func ClassifyAuditEvent(event types.AuditEvent) AuditClassification {
	classification := AuditClassification{}
	switch event.Action {
	case "cluster.registered":
		classification.ManagedOperation = event.ObjectType == "cluster" && event.ObjectID != ""
		classification.ClusterID = event.ObjectID
	case "platform-resource.provisioned":
		classification.ManagedOperation = event.ObjectID != ""
	case "rollout.completed":
		classification.ManagedOperation = event.ObjectID != ""
		classification.Feature = FeatureFleetRollouts
	}
	if _, ok := userWriteActions[event.Action]; !ok {
		return classification
	}
	if event.Impersonator != "" || event.ActorClass == types.ActorClassMachine {
		return classification
	}
	if event.ActorClass != types.ActorClassHuman || event.Actor == "" {
		classification.QuarantineReason = "actor_class_unknown"
		return classification
	}
	classification.UserActivity = true
	if event.Action == "approval.approved" || event.Action == "approval.rejected" {
		classification.Feature = FeatureApprovals
	}
	return classification
}

func CanonicalActorSubject(actor string) string {
	return strings.TrimPrefix(actor, "user:")
}
