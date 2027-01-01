package adoption

import (
	"testing"

	"github.com/7K-Inari/inari-server/internal/types"
)

func TestMeaningfulReadRegistryIsExact(t *testing.T) {
	allowed := []string{
		"listCatalog", "getCatalogItem", "getSourceCatalogItem",
		"listTemplates", "getTemplate", "getSourceTemplate",
	}
	for _, operation := range allowed {
		if !IsMeaningfulReadOperation(operation) {
			t.Errorf("approved read %q is not classified as meaningful", operation)
		}
	}
	for _, operation := range []string{
		"", "listClusters", "getCluster", "listInstances", "getMyPermissions",
		"listAuditEvents", "getOrganizationAdoption", "getRiceProposal", "unknown",
	} {
		if IsMeaningfulReadOperation(operation) {
			t.Errorf("excluded read %q was classified as meaningful", operation)
		}
	}
}

func TestRequiredExistingWritesAreRegistered(t *testing.T) {
	for _, action := range []string{"gitrepo.registered", "gitrepo.updated", "gitrepo.unregistered", "addon.adopted", "addon.updated", "addon.prune_enabled", "addon.deleted", "iam.apply", "user_git.connected", "user_git.disconnected", "member.added"} {
		if !ClassifyAuditEvent(types.AuditEvent{Actor: "subject-a", ActorClass: types.ActorClassHuman, Action: action}).UserActivity {
			t.Errorf("existing user write %q is missing from the positive registry", action)
		}
	}
}

func TestAuditClassificationRequiresPositiveHumanProvenance(t *testing.T) {
	machine := ClassifyAuditEvent(types.AuditEvent{Actor: "service-1", ActorClass: types.ActorClassMachine, Action: "deploy.requested"})
	if machine.UserActivity || machine.QuarantineReason != "" {
		t.Fatalf("machine actor classification = %+v, want explicit exclusion", machine)
	}
	unknown := ClassifyAuditEvent(types.AuditEvent{Actor: "service-1", ActorClass: types.ActorClassUnknown, Action: "deploy.requested"})
	if unknown.UserActivity || unknown.QuarantineReason != "actor_class_unknown" {
		t.Fatalf("unknown actor classification = %+v, want quarantine", unknown)
	}
	human := ClassifyAuditEvent(types.AuditEvent{Actor: "user:subject-1", ActorClass: types.ActorClassHuman, Action: "deploy.requested"})
	if !human.UserActivity || CanonicalActorSubject("user:subject-1") != "subject-1" {
		t.Fatalf("human actor classification = %+v", human)
	}
}

func TestAuditClassificationSeparatesUsersAutomationAndManagedOperations(t *testing.T) {
	tests := []struct {
		name      string
		event     types.AuditEvent
		user      bool
		managed   bool
		feature   string
		clusterID string
	}{
		{name: "human deploy request", event: types.AuditEvent{Actor: "subject-1", ActorClass: types.ActorClassHuman, Action: "deploy.requested", ObjectType: "resource_instance", ObjectID: "instance-1"}, user: true},
		{name: "human approval rejection is successful feature use", event: types.AuditEvent{Actor: "subject-1", ActorClass: types.ActorClassHuman, Action: "approval.rejected"}, user: true, feature: FeatureApprovals},
		{name: "automation impersonation is not a user", event: types.AuditEvent{Actor: "subject-1", Impersonator: "user:tenant-acme-automation", Action: "deploy.requested"}},
		{name: "agent status is ignored", event: types.AuditEvent{Actor: "agent:cluster-1", Action: "instance.status"}},
		{name: "heartbeat is ignored", event: types.AuditEvent{Actor: "agent:cluster-1", Action: "capabilities.ingested"}},
		{name: "generic unknown event is ignored", event: types.AuditEvent{Actor: "subject-1", Action: "support.example"}},
		{name: "registration is managed but not a human user action", event: types.AuditEvent{OrgID: "org:acme", Actor: "agent:cluster-1", Action: "cluster.registered", ObjectType: "cluster", ObjectID: "cluster-1"}, managed: true, clusterID: "cluster-1"},
		{name: "completed rollout activates org and feature", event: types.AuditEvent{OrgID: "org:acme", Actor: "system:fleetmanager", Action: "rollout.completed", ObjectType: "rollout", ObjectID: "rollout-1"}, managed: true, feature: FeatureFleetRollouts},
		{name: "ready platform resource is managed", event: types.AuditEvent{OrgID: "org:acme", Actor: "inari-server", Action: "platform-resource.provisioned", ObjectType: "platform_resource", ObjectID: "resource-1"}, managed: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := ClassifyAuditEvent(test.event)
			if got.UserActivity != test.user || got.ManagedOperation != test.managed || got.Feature != test.feature || got.ClusterID != test.clusterID {
				t.Fatalf("classification = %+v, want user=%t managed=%t feature=%q cluster=%q", got, test.user, test.managed, test.feature, test.clusterID)
			}
		})
	}
}
