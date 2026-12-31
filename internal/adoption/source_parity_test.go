package adoption

import (
	"testing"

	"github.com/7K-Inari/inari-server/internal/types"
)

// TestSourceRegistryParity keeps every positive write action and every managed
// operation wired to the classifier used by both incremental and backfill paths.
func TestSourceRegistryParity(t *testing.T) {
	for action := range userWriteActions {
		classification := ClassifyAuditEvent(types.AuditEvent{Actor: "subject-a", Action: action})
		if !classification.UserActivity {
			t.Errorf("registered user write %q is not classified as user activity", action)
		}
	}
	for action, expected := range map[string]AuditClassification{
		"cluster.registered":            {ManagedOperation: true, ClusterID: "cluster-a"},
		"platform-resource.provisioned": {ManagedOperation: true},
		"rollout.completed":             {ManagedOperation: true, Feature: FeatureFleetRollouts},
	} {
		classification := ClassifyAuditEvent(types.AuditEvent{Actor: "system:source", Action: action, ObjectType: "cluster", ObjectID: "cluster-a"})
		if classification.ManagedOperation != expected.ManagedOperation || classification.ClusterID != expected.ClusterID || classification.Feature != expected.Feature {
			t.Errorf("managed action %q classification = %+v, want %+v", action, classification, expected)
		}
	}
	if len(meaningfulReadOperations) != 6 {
		t.Errorf("meaningful read registry size = %d, want exactly 6", len(meaningfulReadOperations))
	}
}
