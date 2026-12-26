package agentfleet

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/oklog/ulid/v2"

	"github.com/7K-Inari/inari-server/internal/types"
)

// Serializable protocol shapes mirror the agent harness's public fixture JSON.
type CapabilitySpec struct {
	Kind           string          `json:"kind,omitempty"`
	Group          string          `json:"group,omitempty"`
	Name           string          `json:"name"`
	Version        string          `json:"version,omitempty"`
	Schema         json.RawMessage `json:"schema,omitempty"`
	UIHints        json.RawMessage `json:"uiHints,omitempty"`
	ManagementMode string          `json:"managementMode,omitempty"`
	Action         string          `json:"action,omitempty"`
	TemplateIndex  *int            `json:"templateIndex,omitempty"`
}

type ResourceRefSpec struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
	UID       string `json:"uid,omitempty"`
}

type StatusSpec struct {
	Resource ResourceRefSpec `json:"resource"`
	Health   string          `json:"health"`
	Sync     string          `json:"sync,omitempty"`
	Message  string          `json:"message,omitempty"`
}

type AddonSpec struct {
	CatalogItem     string `json:"catalogItem"`
	ReleaseName     string `json:"releaseName,omitempty"`
	Namespace       string `json:"namespace,omitempty"`
	DetectedVersion string `json:"detectedVersion,omitempty"`
	Chart           string `json:"chart,omitempty"`
	RepoURL         string `json:"repoUrl,omitempty"`
}

type AgentSpec struct {
	TenantID     string           `json:"tenantId"`
	ClusterID    string           `json:"clusterId"`
	Capabilities []CapabilitySpec `json:"capabilities"`
	Statuses     []StatusSpec     `json:"statuses"`
	Addons       []AddonSpec      `json:"addons,omitempty"`
}

type DatasetProfile string

const (
	DatasetProfileRelease       DatasetProfile = ""
	DatasetProfileDiagnostic200 DatasetProfile = "diagnostic-200"
)

type Dataset struct {
	SchemaVersion             string           `json:"schemaVersion"`
	Profile                   DatasetProfile   `json:"profile,omitempty"`
	RunID                     string           `json:"runId"`
	ShapeSHA256               string           `json:"shapeSha256"`
	ShapeSource               string           `json:"shapeSource"`
	CapturedAt                time.Time        `json:"capturedAt"`
	CapabilityIntervalSeconds float64          `json:"capabilityIntervalSeconds"`
	StatusIntervalSeconds     float64          `json:"statusIntervalSeconds"`
	CapabilityTemplates       []CapabilitySpec `json:"capabilityTemplates,omitempty"`
	Agents                    []AgentSpec      `json:"agents"`
	rawSHA256                 string
}

type EventSample struct {
	Type        string    `json:"type"`
	At          time.Time `json:"at"`
	Bytes       int       `json:"bytes"`
	Items       int       `json:"items,omitempty"`
	FullSync    bool      `json:"fullSync,omitempty"`
	SchemaBytes int       `json:"schemaBytes,omitempty"`
}

type CapturedShape struct {
	Source       string           `json:"source"`
	StartedAt    time.Time        `json:"startedAt"`
	EndedAt      time.Time        `json:"endedAt"`
	CapturedAt   time.Time        `json:"capturedAt"`
	SHA256       string           `json:"sha256"`
	Capabilities []CapabilitySpec `json:"capabilities"`
	Statuses     []StatusSpec     `json:"statuses"`
	Addons       []AddonSpec      `json:"addons"`
	Samples      []EventSample    `json:"samples"`
}

const liveInstancesPerAgent = 50

func validRunID(runID string) bool {
	if len(runID) == 0 || len(runID) > 128 || !strings.HasPrefix(runID, "e2e-") || !strings.Contains(runID, "-load") {
		return false
	}
	for _, r := range runID {
		if r != '-' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

// FleetFixture contains both simulator JSON and real store entities.
type FleetFixture struct {
	Dataset   Dataset
	Clusters  []types.Cluster
	Instances []types.ResourceInstance
	Extension types.Extension
}

func validateCapturedShape(shape CapturedShape) error {
	if shape.Source != "real-agent" {
		return errors.New("agentfleet: live dataset requires a real-agent shape")
	}
	rawDigest, err := hex.DecodeString(shape.SHA256)
	if err != nil || len(rawDigest) != 32 || shape.CapturedAt.IsZero() || shape.StartedAt.IsZero() || shape.EndedAt.IsZero() {
		return errors.New("agentfleet: invalid real-agent shape provenance")
	}
	if shape.EndedAt.Sub(shape.StartedAt) < 15*time.Minute {
		return errors.New("agentfleet: real-agent shape must cover at least 15 minutes")
	}
	raw := shape
	raw.SHA256 = ""
	digestInput, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(digestInput)
	if hex.EncodeToString(digest[:]) != shape.SHA256 {
		return errors.New("agentfleet: real-agent shape digest does not match its contents")
	}
	return nil
}

func GenerateFleet(shape CapturedShape, runID, orgID string) (*FleetFixture, error) {
	return GenerateFleetForProfile(shape, runID, orgID, DatasetProfileRelease)
}

func GenerateFleetForProfile(shape CapturedShape, runID, orgID string, profile DatasetProfile) (*FleetFixture, error) {
	if err := validateCapturedShape(shape); err != nil {
		return nil, err
	}
	expectedAgents := 100
	switch profile {
	case DatasetProfileRelease:
	case DatasetProfileDiagnostic200:
		expectedAgents = 200
	default:
		return nil, fmt.Errorf("agentfleet: unsupported dataset profile %q", profile)
	}
	if len(shape.Capabilities) == 0 || len(shape.Statuses) == 0 {
		return nil, errors.New("agentfleet: shape needs capability and status distributions")
	}
	if !validRunID(runID) || orgID == "" {
		return nil, errors.New("agentfleet: invalid run ID or organization")
	}

	capabilityInterval, err := empiricalCycleInterval(shape, "EVENT_TYPE_CAPABILITY_UPDATE", len(shape.Capabilities))
	if err != nil {
		return nil, err
	}
	statusInterval, err := empiricalCycleInterval(shape, "EVENT_TYPE_STATUS_UPDATE", liveInstancesPerAgent)
	if err != nil {
		return nil, err
	}
	fixture := &FleetFixture{Dataset: Dataset{
		SchemaVersion: "v1", Profile: profile, RunID: runID, ShapeSHA256: shape.SHA256,
		ShapeSource: shape.Source, CapturedAt: shape.CapturedAt,
		CapabilityIntervalSeconds: capabilityInterval, StatusIntervalSeconds: statusInterval,
		CapabilityTemplates: append([]CapabilitySpec(nil), shape.Capabilities...),
	}}
	for i := range fixture.Dataset.CapabilityTemplates {
		if fixture.Dataset.CapabilityTemplates[i].ManagementMode == "" {
			fixture.Dataset.CapabilityTemplates[i].ManagementMode = "observe-only"
		}
		if fixture.Dataset.CapabilityTemplates[i].Action == "" {
			fixture.Dataset.CapabilityTemplates[i].Action = "upsert"
		}
	}
	for i := 0; i < expectedAgents; i++ {
		clusterID := fmt.Sprintf("%s-c%03d", runID, i)
		agent := AgentSpec{TenantID: orgID, ClusterID: clusterID, Addons: append([]AddonSpec(nil), shape.Addons...)}
		for j := range shape.Capabilities {
			index := j
			agent.Capabilities = append(agent.Capabilities, CapabilitySpec{
				Name: fmt.Sprintf("%s-cap-%03d", clusterID, j), TemplateIndex: &index,
			})
		}
		fixture.Clusters = append(fixture.Clusters, types.Cluster{
			ID: clusterID, OrgID: orgID, Name: clusterID, State: types.ClusterStateActive,
			KeycloakClientID: "cluster-" + clusterID,
			Labels:           map[string]string{"agentfleet/run-id": runID},
		})
		for j := 0; j < liveInstancesPerAgent; j++ {
			template := shape.Statuses[(i*50+j)%len(shape.Statuses)]
			instanceID := deterministicULID(fmt.Sprintf("%s/%s/%02d", runID, clusterID, j))
			instanceUID := uuid.NewSHA1(uuid.NameSpaceOID, []byte(runID+"/"+instanceID)).String()
			kind := template.Resource.Kind
			if kind == "" {
				kind = "WebService"
			}
			name := fmt.Sprintf("%s-instance-%03d-%02d", runID, i, j)
			if kind == "Application" {
				name = "inari-" + strings.ToLower(instanceID)
			}
			namespace := template.Resource.Namespace
			health := template.Health
			if health == "" {
				health = "healthy"
			}
			syncState := template.Sync
			if syncState == "" {
				syncState = "synced"
			}
			agent.Statuses = append(agent.Statuses, StatusSpec{
				Resource: ResourceRefSpec{Kind: kind, Name: name, Namespace: namespace, UID: instanceUID},
				Health:   health, Sync: syncState, Message: template.Message,
			})
			fixture.Instances = append(fixture.Instances, types.ResourceInstance{
				ID: instanceID, UID: instanceUID, OrgID: orgID, ClusterID: clusterID,
				CatalogItemID: "platform:agentfleet", Version: "v1", Spec: json.RawMessage(`{}`),
				ResourceRef: types.ResourceRef{Kind: kind, Name: name, Namespace: namespace},
				Health:      health, SyncState: syncState, State: types.InstanceStateRunning,
				ManagementMode: types.ManagementModeAdopt, Generation: 1,
			})
		}
		fixture.Dataset.Agents = append(fixture.Dataset.Agents, agent)
	}
	extensionName := runID + "-command"
	fixture.Extension = types.Extension{
		ID: "extension:" + extensionName, OrgID: orgID, Name: extensionName,
		Version: "v1", Kind: "backend", Manifest: json.RawMessage(`{}`),
		State: types.ExtensionStateReady, ClientID: "ext-" + extensionName,
	}
	raw, err := json.Marshal(fixture.Dataset)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(raw)
	fixture.Dataset.rawSHA256 = hex.EncodeToString(digest[:])
	return fixture, nil
}

func deterministicULID(seed string) string {
	digest := sha256.Sum256([]byte(seed))
	var id ulid.ULID
	copy(id[:], digest[:16])
	return id.String()
}

func empiricalCycleInterval(shape CapturedShape, eventType string, replayItems int) (float64, error) {
	if replayItems <= 0 {
		return 0, fmt.Errorf("agentfleet: replay cycle for %s is empty", eventType)
	}
	observedItems := 0
	samples := 0
	for _, sample := range shape.Samples {
		if sample.Type != eventType {
			continue
		}
		if sample.At.IsZero() || sample.At.Before(shape.StartedAt) || sample.At.After(shape.EndedAt) {
			return 0, fmt.Errorf("agentfleet: %s sample is outside the capture window", eventType)
		}
		samples++
		observedItems += sample.Items
	}
	if samples < 2 || observedItems <= 0 {
		return 0, fmt.Errorf("agentfleet: representative shape lacks %s rate samples", eventType)
	}
	windowSeconds := shape.EndedAt.Sub(shape.StartedAt).Seconds()
	// One replay cycle emits replayItems. Normalize the observed item count over
	// the full capture window so bursts and multi-chunk full syncs are not
	// mistaken for independent producer cycles and multiplied by the fan-out.
	seconds := windowSeconds * float64(replayItems) / float64(observedItems)
	if seconds <= 0 {
		return 0, fmt.Errorf("agentfleet: representative %s interval is zero", eventType)
	}
	return seconds, nil
}
