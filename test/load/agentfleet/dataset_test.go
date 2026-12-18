package agentfleet

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/types"
)

func validCapturedShape() CapturedShape {
	return CapturedShape{
		Source: "real-agent", CapturedAt: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC), SHA256: strings.Repeat("a", 64),
		Capabilities: []CapabilitySpec{{Kind: "crd", Group: "example.io", Name: "widgets.example.io", Version: "v1", Schema: json.RawMessage(`{"type":"object"}`), ManagementMode: "observe-only"}},
		Statuses: []StatusSpec{
			{Resource: ResourceRefSpec{Kind: "Application", Name: "inari-real", Namespace: "argocd"}, Health: "healthy", Sync: "synced"},
			{Resource: ResourceRefSpec{Kind: "WebService", Name: "real-generic", Namespace: "apps"}, Health: "healthy", Sync: "synced"},
		},
		Addons: []AddonSpec{{CatalogItem: "platform:cert-manager", ReleaseName: "cert-manager", Namespace: "cert-manager", Chart: "cert-manager"}},
		Samples: []EventSample{
			{Type: "EVENT_TYPE_CAPABILITY_UPDATE", At: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)},
			{Type: "EVENT_TYPE_CAPABILITY_UPDATE", At: time.Date(2026, 12, 18, 0, 5, 0, 0, time.UTC)},
			{Type: "EVENT_TYPE_STATUS_UPDATE", At: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)},
			{Type: "EVENT_TYPE_STATUS_UPDATE", At: time.Date(2026, 12, 18, 0, 1, 0, 0, time.UTC)},
		},
	}
}

func TestGenerateFleetExactEnvelopeAndResourceRefs(t *testing.T) {
	shape := validCapturedShape()
	first, err := GenerateFleet(shape, "e2e-run-load", "org:e2e")
	if err != nil {
		t.Fatal(err)
	}
	second, err := GenerateFleet(shape, "e2e-run-load", "org:e2e")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatal("same shape and seed produced different fixtures")
	}
	if len(first.Dataset.Agents) != 100 || len(first.Clusters) != 100 || len(first.Instances) != 5000 {
		t.Fatalf("agents/clusters/instances = %d/%d/%d", len(first.Dataset.Agents), len(first.Clusters), len(first.Instances))
	}
	ids := map[string]bool{}
	uids := map[string]bool{}
	perCluster := map[string]int{}
	for _, instance := range first.Instances {
		if ids[instance.ID] || uids[instance.UID] {
			t.Fatalf("duplicate instance identity: %s/%s", instance.ID, instance.UID)
		}
		ids[instance.ID], uids[instance.UID] = true, true
		perCluster[instance.ClusterID]++
		if instance.ResourceRef.Kind == "Application" && instance.ResourceRef.Name != "inari-"+strings.ToLower(instance.ID) {
			t.Fatalf("app ref %q does not map to instance %s", instance.ResourceRef.Name, instance.ID)
		}
	}
	if len(ids) != 5000 || len(perCluster) != 100 {
		t.Fatalf("unique IDs/clusters = %d/%d", len(ids), len(perCluster))
	}
	for cluster, count := range perCluster {
		if count != 50 {
			t.Fatalf("cluster %s has %d instances, want 50", cluster, count)
		}
	}
	if first.Dataset.ShapeSource != "real-agent" || first.Dataset.ShapeSHA256 != shape.SHA256 || first.Dataset.CapturedAt != shape.CapturedAt {
		t.Fatalf("shape provenance lost: %+v", first.Dataset)
	}
	if first.Extension.State != types.ExtensionStateReady || first.Extension.Name != "e2e-run-load-command" || first.Extension.ClientID != "ext-e2e-run-load-command" {
		t.Fatalf("invalid command fixture: %+v", first.Extension)
	}
}

func TestGenerateFleetRejectsUnprovenShape(t *testing.T) {
	shape := validCapturedShape()
	shape.Source = "offline-test"
	if _, err := GenerateFleet(shape, "e2e-run-load", "org:e2e"); err == nil || !strings.Contains(err.Error(), "real-agent") {
		t.Fatalf("offline shape error = %v", err)
	}
	shape = validCapturedShape()
	shape.Statuses = nil
	if _, err := GenerateFleet(shape, "e2e-run-load", "org:e2e"); err == nil {
		t.Fatal("shape without status distribution passed")
	}
}
