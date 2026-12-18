package agentfleet

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

type ScenarioResult struct {
	ID         string            `json:"id"`
	StartedAt  time.Time         `json:"startedAt"`
	EndedAt    time.Time         `json:"endedAt"`
	Verdict    string            `json:"verdict"`
	Violations []Violation       `json:"violations,omitempty"`
	Metrics    ScenarioMetrics   `json:"metrics"`
	Evidence   map[string]string `json:"evidence,omitempty"`
}

type CleanupEvidence struct {
	GeneratorsStopped bool     `json:"generatorsStopped"`
	IdentitiesDeleted bool     `json:"identitiesDeleted"`
	FixturesDeleted   bool     `json:"fixturesDeleted"`
	TuplesDeleted     bool     `json:"tuplesDeleted"`
	ResetRestored     bool     `json:"resetRestored"`
	ReplicasRestored  bool     `json:"replicasRestored"`
	NodesRestored     bool     `json:"nodesRestored"`
	FinalHealth       bool     `json:"finalHealth"`
	Residuals         []string `json:"residuals,omitempty"`
}

func (c CleanupEvidence) Complete() bool {
	return c.GeneratorsStopped && c.IdentitiesDeleted && c.FixturesDeleted && c.TuplesDeleted && c.ResetRestored && c.ReplicasRestored && c.NodesRestored && c.FinalHealth && len(c.Residuals) == 0
}

type RunManifest struct {
	SchemaVersion             string            `json:"schemaVersion"`
	RunID                     string            `json:"runId"`
	Mode                      string            `json:"mode"`
	BaselineSHA               string            `json:"baselineSha"`
	BaselineImageDigest       string            `json:"baselineImageDigest"`
	HarnessSHAs               map[string]string `json:"harnessShas"`
	IndependentTenantClusters bool              `json:"independentTenantClusters"`
	ProtocolIdentities        int               `json:"protocolIdentities"`
	Shape                     ShapeSummary      `json:"shape"`
	Scenarios                 []ScenarioResult  `json:"scenarios"`
	Cleanup                   CleanupEvidence   `json:"cleanup"`
	ExternalArtifacts         map[string]string `json:"externalArtifacts,omitempty"`
}

// ShapeSummary is duplicated in JSON only through this alias to keep the
// manifest independent from raw shape templates.
type ShapeSummary struct {
	Source              string  `json:"source"`
	SHA256              string  `json:"sha256"`
	Messages            int     `json:"messages"`
	Bytes               int     `json:"bytes"`
	CapabilityCount     int     `json:"capabilityCount"`
	StatusCount         int     `json:"statusCount"`
	AddonReports        int     `json:"addonReports"`
	FullSyncChunks      int     `json:"fullSyncChunks"`
	EmptyFullSyncChunks int     `json:"emptyFullSyncChunks"`
	DurationSeconds     float64 `json:"durationSeconds"`
	MessagesPerSecond   float64 `json:"messagesPerSecond"`
	BytesPerSecond      float64 `json:"bytesPerSecond"`
}

func WriteRunManifest(path string, manifest RunManifest, secrets []string) error {
	raw, err := SanitizeArtifact(manifest, secrets)
	if err != nil {
		return err
	}
	var pretty any
	if err := json.Unmarshal(raw, &pretty); err != nil {
		return err
	}
	raw, err = json.MarshalIndent(pretty, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func LoadCapturedShape(path string) (CapturedShape, error) {
	file, err := os.Open(path)
	if err != nil {
		return CapturedShape{}, err
	}
	defer file.Close()
	var shape CapturedShape
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&shape); err != nil {
		return CapturedShape{}, err
	}
	if shape.Source != "real-agent" || shape.SHA256 == "" || shape.CapturedAt.IsZero() {
		return CapturedShape{}, errors.New("agentfleet: captured shape lacks real-agent provenance")
	}
	return shape, nil
}

func summarizeCapturedShape(shape CapturedShape) ShapeSummary {
	summary := ShapeSummary{Source: shape.Source, SHA256: shape.SHA256, CapabilityCount: len(shape.Capabilities), StatusCount: len(shape.Statuses)}
	for _, sample := range shape.Samples {
		summary.Messages++
		summary.Bytes += sample.Bytes
		if sample.Type == "EVENT_TYPE_REPORT_ADDONS" {
			summary.AddonReports++
		}
		if sample.FullSync {
			summary.FullSyncChunks++
			if sample.Items == 0 {
				summary.EmptyFullSyncChunks++
			}
		}
	}
	if len(shape.Samples) > 1 {
		summary.DurationSeconds = shape.Samples[len(shape.Samples)-1].At.Sub(shape.Samples[0].At).Seconds()
	}
	if summary.DurationSeconds > 0 {
		summary.MessagesPerSecond = float64(summary.Messages) / summary.DurationSeconds
		summary.BytesPerSecond = float64(summary.Bytes) / summary.DurationSeconds
	}
	return summary
}

func WritePrivateJSON(path string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}
