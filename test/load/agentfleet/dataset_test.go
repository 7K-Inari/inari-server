package agentfleet

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/types"
)

func validCapturedShape() CapturedShape {
	startedAt := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	shape := CapturedShape{
		Source: "real-agent", StartedAt: startedAt, EndedAt: startedAt.Add(15 * time.Minute), CapturedAt: startedAt.Add(15 * time.Minute),
		Capabilities: []CapabilitySpec{{Kind: "crd", Group: "example.io", Name: "widgets.example.io", Version: "v1", Schema: json.RawMessage(`{"type":"object"}`), ManagementMode: "observe-only"}},
		Statuses: []StatusSpec{
			{Resource: ResourceRefSpec{Kind: "Application", Name: "inari-real", Namespace: "argocd"}, Health: "healthy", Sync: "synced"},
			{Resource: ResourceRefSpec{Kind: "WebService", Name: "real-generic", Namespace: "apps"}, Health: "healthy", Sync: "synced"},
		},
		Addons: []AddonSpec{{CatalogItem: "platform:cert-manager", ReleaseName: "cert-manager", Namespace: "cert-manager", Chart: "cert-manager"}},
		Samples: []EventSample{
			{Type: "EVENT_TYPE_CAPABILITY_UPDATE", At: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC), Items: 1},
			{Type: "EVENT_TYPE_CAPABILITY_UPDATE", At: time.Date(2026, 12, 18, 0, 5, 0, 0, time.UTC), Items: 1},
			{Type: "EVENT_TYPE_STATUS_UPDATE", At: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC), Items: 1},
			{Type: "EVENT_TYPE_STATUS_UPDATE", At: time.Date(2026, 12, 18, 0, 1, 0, 0, time.UTC), Items: 1},
		},
	}
	return sealCapturedShape(shape)
}

func sealCapturedShape(shape CapturedShape) CapturedShape {
	shape.SHA256 = ""
	raw, err := json.Marshal(shape)
	if err != nil {
		panic(err)
	}
	digest := sha256.Sum256(raw)
	shape.SHA256 = hex.EncodeToString(digest[:])
	return shape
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
	if len(first.Dataset.CapabilityTemplates) != 1 || string(first.Dataset.CapabilityTemplates[0].Schema) != `{"type":"object"}` {
		t.Fatalf("shared capability templates = %+v", first.Dataset.CapabilityTemplates)
	}
	for i, agent := range first.Dataset.Agents {
		capability := agent.Capabilities[0]
		if capability.TemplateIndex == nil || *capability.TemplateIndex != 0 || capability.Kind != "" || len(capability.Schema) != 0 || capability.Name != agent.ClusterID+"-cap-000" {
			t.Fatalf("agent %d capability reference = %+v", i, capability)
		}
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

func TestValidateCLIGeneratesDiagnostic200Profile(t *testing.T) {
	shapePath := filepath.Join(t.TempDir(), "shape.json")
	if err := WritePrivateJSON(shapePath, validCapturedShape()); err != nil {
		t.Fatal(err)
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stdout
	os.Stdout = writer
	var output bytes.Buffer
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(&output, reader)
		close(done)
	}()
	validateErr := validateCLI([]string{
		"--shape", shapePath,
		"--run-id", "e2e-diagnostic-load",
		"--org-id", "org:e2e",
		"--profile", "200",
	})
	_ = writer.Close()
	os.Stdout = original
	<-done
	_ = reader.Close()
	if validateErr != nil {
		t.Fatalf("diagnostic-200 validation rejected: %v", validateErr)
	}
	var dataset struct {
		Profile string      `json:"profile"`
		Agents  []AgentSpec `json:"agents"`
	}
	if err := json.Unmarshal(output.Bytes(), &dataset); err != nil {
		t.Fatalf("decode diagnostic dataset: %v", err)
	}
	if dataset.Profile != "diagnostic-200" || len(dataset.Agents) != 200 {
		t.Fatalf("diagnostic profile/agents = %q/%d", dataset.Profile, len(dataset.Agents))
	}
	instances := 0
	for _, agent := range dataset.Agents {
		instances += len(agent.Statuses)
	}
	if instances != 10000 {
		t.Fatalf("diagnostic instances = %d, want 10000", instances)
	}
}

func TestGenerateFleetNormalizesBurstRatesToReplayCycles(t *testing.T) {
	shape := validCapturedShape()
	shape.Capabilities = make([]CapabilitySpec, 50)
	shape.Statuses = make([]StatusSpec, 50)
	for i := 0; i < 50; i++ {
		shape.Capabilities[i] = CapabilitySpec{Kind: "crd", Name: "cap", ManagementMode: "observe-only"}
		shape.Statuses[i] = StatusSpec{Resource: ResourceRefSpec{Kind: "Application", Name: "app"}, Health: "healthy"}
	}
	shape.Samples = nil
	// Two 50-resource status bursts and four 25-item capability chunks over a
	// 15-minute observed window must replay as one 50-item cycle every 450s.
	for burst := 0; burst < 2; burst++ {
		at := shape.StartedAt.Add(time.Duration(burst*450) * time.Second)
		for i := 0; i < 50; i++ {
			shape.Samples = append(shape.Samples, EventSample{Type: "EVENT_TYPE_STATUS_UPDATE", At: at, Items: 1})
		}
		for i := 0; i < 2; i++ {
			shape.Samples = append(shape.Samples, EventSample{Type: "EVENT_TYPE_CAPABILITY_UPDATE", At: at, Items: 25})
		}
	}
	shape.EndedAt = shape.StartedAt.Add(15 * time.Minute)
	shape.CapturedAt = shape.EndedAt
	shape = sealCapturedShape(shape)
	fixture, err := GenerateFleet(shape, "e2e-run-load", "org:e2e")
	if err != nil {
		t.Fatal(err)
	}
	if fixture.Dataset.StatusIntervalSeconds != 450 || fixture.Dataset.CapabilityIntervalSeconds != 450 {
		t.Fatalf("cycle intervals capability/status = %v/%v, want 450/450", fixture.Dataset.CapabilityIntervalSeconds, fixture.Dataset.StatusIntervalSeconds)
	}
}

func TestGenerateFleetUsesActualGeneratedStatusBurstSize(t *testing.T) {
	shape := validCapturedShape()
	// Two captured resource templates are expanded to the approved 50 instances
	// per agent. The rate calculation must use that real replay fan-out, not the
	// number of templates in the capture.
	shape.Statuses = shape.Statuses[:2]
	shape.Samples = []EventSample{
		{Type: "EVENT_TYPE_CAPABILITY_UPDATE", At: shape.StartedAt, Items: 1},
		{Type: "EVENT_TYPE_CAPABILITY_UPDATE", At: shape.StartedAt.Add(450 * time.Second), Items: 1},
	}
	for i := 0; i < 100; i++ {
		at := shape.StartedAt.Add(time.Duration(i%2*450) * time.Second)
		shape.Samples = append(shape.Samples, EventSample{Type: "EVENT_TYPE_STATUS_UPDATE", At: at, Items: 1})
	}
	shape = sealCapturedShape(shape)
	fixture, err := GenerateFleet(shape, "e2e-run-load", "org:e2e")
	if err != nil {
		t.Fatal(err)
	}
	if got := fixture.Dataset.StatusIntervalSeconds; got != 450 {
		t.Fatalf("status cycle interval = %v, want 450 for the generated 50-resource burst", got)
	}
}

func TestGenerateFleetRejectsUnsafeRunID(t *testing.T) {
	if _, err := GenerateFleet(validCapturedShape(), "e2e-../outside-load", "org:e2e"); err == nil {
		t.Fatal("run ID with path traversal passed")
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
	shape = validCapturedShape()
	shape.Capabilities[0].Name = "tampered.example.io"
	if _, err := GenerateFleet(shape, "e2e-run-load", "org:e2e"); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("tampered shape error = %v, want digest mismatch", err)
	}
}
