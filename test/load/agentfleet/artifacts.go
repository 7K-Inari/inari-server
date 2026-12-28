package agentfleet

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type ScenarioResult struct {
	ID                    string                 `json:"id"`
	StartedAt             time.Time              `json:"startedAt"`
	EndedAt               time.Time              `json:"endedAt"`
	Verdict               string                 `json:"verdict"`
	Violations            []Violation            `json:"violations,omitempty"`
	Metrics               ScenarioMetrics        `json:"metrics"`
	ServiceMetricEvidence *ServiceMetricEvidence `json:"serviceMetricEvidence,omitempty"`
	Restarts              PodRestartDelta        `json:"restarts"`
	Evidence              map[string]string      `json:"evidence,omitempty"`
}

type CleanupEvidence struct {
	Restoration       RestorationEvidence `json:"restoration"`
	GeneratorsStopped bool                `json:"generatorsStopped"`
	IdentitiesDeleted bool                `json:"identitiesDeleted"`
	FixturesDeleted   bool                `json:"fixturesDeleted"`
	TuplesDeleted     bool                `json:"tuplesDeleted"`
	ResetRestored     bool                `json:"resetRestored"`
	ReplicasRestored  bool                `json:"replicasRestored"`
	NodesRestored     bool                `json:"nodesRestored"`
	FinalHealth       bool                `json:"finalHealth"`
	Residuals         []string            `json:"residuals,omitempty"`
}

func (c CleanupEvidence) Complete() bool {
	return c.GeneratorsStopped && c.IdentitiesDeleted && c.FixturesDeleted && c.TuplesDeleted && c.ResetRestored && c.ReplicasRestored && c.NodesRestored && c.FinalHealth && len(c.Residuals) == 0
}

type ArtifactReference struct {
	URI    string `json:"uri"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

func validateArtifactReference(reference ArtifactReference) error {
	parsed, err := url.Parse(reference.URI)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.ForceQuery {
		return errors.New("agentfleet: external artifact URI must be absolute and credential-free")
	}
	digest, err := hex.DecodeString(reference.SHA256)
	if err != nil || len(digest) != 32 || reference.Bytes <= 0 {
		return errors.New("agentfleet: external artifact requires a SHA-256 digest and non-zero size")
	}
	return nil
}

// EvidenceStore retains sensitive raw evidence locally while recording a
// credential-free external URI and exact content digest in the small manifest.
type EvidenceStore struct {
	ArtifactRoot string
	RunID        string
	ExternalBase string
}

func (s EvidenceStore) WriteJSON(relative string, value any) (ArtifactReference, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return ArtifactReference{}, err
	}
	return s.Write(relative, raw)
}

func (s EvidenceStore) Write(relative string, raw []byte) (ArtifactReference, error) {
	clean := filepath.Clean(relative)
	if clean == "." || filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return ArtifactReference{}, errors.New("agentfleet: invalid raw evidence path")
	}
	base, err := url.Parse(s.ExternalBase)
	if err != nil || base.Scheme == "" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" || base.ForceQuery {
		return ArtifactReference{}, errors.New("agentfleet: credential-free external artifact base URI is required")
	}
	if !validRunID(s.RunID) || s.ArtifactRoot == "" || len(raw) == 0 {
		return ArtifactReference{}, errors.New("agentfleet: incomplete evidence store input")
	}
	path := filepath.Join(s.ArtifactRoot, "raw", s.RunID, clean)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return ArtifactReference{}, err
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return ArtifactReference{}, err
	}
	digest := sha256.Sum256(raw)
	uri, err := url.JoinPath(base.String(), s.RunID, filepath.ToSlash(clean))
	if err != nil {
		return ArtifactReference{}, err
	}
	return ArtifactReference{URI: uri, SHA256: hex.EncodeToString(digest[:]), Bytes: int64(len(raw))}, nil
}

type RunManifest struct {
	SchemaVersion             string                       `json:"schemaVersion"`
	RunID                     string                       `json:"runId"`
	Mode                      string                       `json:"mode"`
	BaselineSHA               string                       `json:"baselineSha"`
	BaselineImageDigest       string                       `json:"baselineImageDigest"`
	TargetSHA                 string                       `json:"targetSha,omitempty"`
	TargetImageDigest         string                       `json:"targetImageDigest,omitempty"`
	BaselineRunID             string                       `json:"baselineRunId,omitempty"`
	BaselineManifestSHA256    string                       `json:"baselineManifestSha256,omitempty"`
	HarnessSHAs               map[string]string            `json:"harnessShas"`
	IndependentTenantClusters bool                         `json:"independentTenantClusters"`
	ProtocolIdentities        int                          `json:"protocolIdentities"`
	Shape                     ShapeSummary                 `json:"shape"`
	Scenarios                 []ScenarioResult             `json:"scenarios"`
	EventRecovery             *EventRecoveryReport         `json:"eventRecovery,omitempty"`
	DirectedStream            *DirectedStreamReport        `json:"directedStream,omitempty"`
	Events2x                  *Events2xReport              `json:"events2x,omitempty"`
	Cleanup                   CleanupEvidence              `json:"cleanup"`
	ExternalArtifacts         map[string]ArtifactReference `json:"externalArtifacts,omitempty"`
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

func validateCandidateProvenance(manifest RunManifest) error {
	requiresTarget := manifest.Mode == "candidate" || manifest.Mode == "diagnostic-200" || manifest.Mode == EventRecoveryCase || manifest.Mode == DirectedStreamCase || manifest.Mode == DiagnosticEvents2x
	if !requiresTarget {
		return nil
	}
	if !exactHex(manifest.TargetSHA, 20) {
		return fmt.Errorf("agentfleet: %s target SHA is required", manifest.Mode)
	}
	if !strings.HasPrefix(manifest.TargetImageDigest, "sha256:") || !exactHex(strings.TrimPrefix(manifest.TargetImageDigest, "sha256:"), 32) {
		return fmt.Errorf("agentfleet: %s target image digest is required", manifest.Mode)
	}
	if manifest.Mode == DiagnosticEvents2x {
		if manifest.Events2x == nil {
			return errors.New("agentfleet: events-2x report is required")
		}
		if manifest.Events2x.ClaimScope != "diagnostic-only" {
			return errors.New("agentfleet: events-2x must remain diagnostic-only")
		}
		if !validRunID(manifest.BaselineRunID) || !exactHex(manifest.BaselineManifestSHA256, 32) {
			return errors.New("agentfleet: events-2x baseline run and manifest SHA-256 are required")
		}
		if !exactLowerHex(manifest.Events2x.DatasetSHA256, 32) || !exactLowerHex(manifest.Events2x.BaselineDatasetSHA256, 32) || !exactLowerHex(manifest.Events2x.ShapeSHA256, 32) || !exactLowerHex(manifest.Events2x.SamplerImageDigest, 32) || !exactLowerHex(manifest.Events2x.TemplateSHA256, 32) {
			return errors.New("agentfleet: events-2x dataset/shape/sampler/template provenance is invalid")
		}
		if manifest.Events2x.Status == "COMPLETE" && len(manifest.Events2x.Shards) != 4 {
			return errors.New("agentfleet: events-2x COMPLETE requires all four shards")
		}
		return nil
	}
	if manifest.Mode == DirectedStreamCase {
		if manifest.DirectedStream == nil {
			return errors.New("agentfleet: directed-stream report is required")
		}
		if manifest.DirectedStream.ClaimScope != DirectedClaimScope || manifest.DirectedStream.OwnershipGateSatisfied {
			return errors.New("agentfleet: directed transport cannot satisfy the ownership gate")
		}
		if manifest.DirectedStream.Status == "PASS" {
			return EvaluateDirectedStreamReport(*manifest.DirectedStream)
		}
		return nil
	}
	if manifest.Mode == EventRecoveryCase {
		return nil
	}
	if !validRunID(manifest.BaselineRunID) || !exactHex(manifest.BaselineManifestSHA256, 32) {
		return fmt.Errorf("agentfleet: %s baseline run and manifest SHA-256 are required", manifest.Mode)
	}
	return nil
}

func WriteRunManifest(path string, manifest RunManifest, secrets []string) error {
	if err := validateCandidateProvenance(manifest); err != nil {
		return err
	}
	for name, reference := range manifest.ExternalArtifacts {
		if name == "" {
			return errors.New("agentfleet: external artifact name is empty")
		}
		if err := validateArtifactReference(reference); err != nil {
			return fmt.Errorf("agentfleet: invalid external artifact %q: %w", name, err)
		}
	}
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
	defer func() { _ = file.Close() }()
	var shape CapturedShape
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&shape); err != nil {
		return CapturedShape{}, err
	}
	if err := validateCapturedShape(shape); err != nil {
		return CapturedShape{}, err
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
	summary.DurationSeconds = shape.EndedAt.Sub(shape.StartedAt).Seconds()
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
