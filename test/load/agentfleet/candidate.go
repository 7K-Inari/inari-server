package agentfleet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

type BaselineReference struct {
	RunID          string
	ManifestSHA256 string
	ShapeSHA256    string
}

func LoadBaselineManifest(path string) (BaselineReference, error) {
	if path == "" {
		return BaselineReference{}, errors.New("agentfleet: candidate baseline manifest is required")
	}
	file, err := os.Open(path)
	if err != nil {
		return BaselineReference{}, err
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, 16<<20+1))
	if err != nil {
		return BaselineReference{}, err
	}
	if len(raw) == 0 || len(raw) > 16<<20 {
		return BaselineReference{}, errors.New("agentfleet: baseline manifest is empty or too large")
	}
	var manifest RunManifest
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		return BaselineReference{}, fmt.Errorf("agentfleet: decode baseline manifest: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return BaselineReference{}, errors.New("agentfleet: baseline manifest contains trailing JSON")
	}
	if !validRunID(manifest.RunID) {
		return BaselineReference{}, errors.New("agentfleet: baseline manifest run ID is invalid")
	}
	if !exactHex(manifest.BaselineSHA, 20) || !strings.HasPrefix(manifest.BaselineImageDigest, "sha256:") || !exactHex(strings.TrimPrefix(manifest.BaselineImageDigest, "sha256:"), 32) {
		return BaselineReference{}, errors.New("agentfleet: baseline manifest SHA/digest is invalid")
	}
	if manifest.Mode != "pre-cleanup-baseline" || manifest.ProtocolIdentities != 100 || manifest.IndependentTenantClusters {
		return BaselineReference{}, errors.New("agentfleet: baseline manifest has invalid mode or fleet identity")
	}
	if manifest.Shape.Source != "real-agent" || !exactHex(manifest.Shape.SHA256, 32) {
		return BaselineReference{}, errors.New("agentfleet: baseline manifest lacks real-agent shape provenance")
	}
	if !manifest.Cleanup.Complete() {
		return BaselineReference{}, errors.New("agentfleet: baseline cleanup/restoration is incomplete")
	}
	if len(manifest.Scenarios) != len(ApprovedScenarios()) {
		return BaselineReference{}, errors.New("agentfleet: baseline S1-S5 evidence is incomplete")
	}
	seen := map[string]bool{}
	for _, scenario := range manifest.Scenarios {
		if scenario.StartedAt.IsZero() || scenario.EndedAt.IsZero() || (scenario.Verdict != "PASS" && scenario.Verdict != "FAIL") {
			return BaselineReference{}, fmt.Errorf("agentfleet: baseline scenario %q is incomplete", scenario.ID)
		}
		seen[scenario.ID] = true
	}
	for _, scenario := range ApprovedScenarios() {
		if !seen[scenario.ID] {
			return BaselineReference{}, fmt.Errorf("agentfleet: baseline scenario %s is missing", scenario.ID)
		}
	}
	digest := sha256.Sum256(raw)
	return BaselineReference{
		RunID: manifest.RunID, ManifestSHA256: hex.EncodeToString(digest[:]), ShapeSHA256: manifest.Shape.SHA256,
	}, nil
}

func (o *Orchestrator) linkBaselineShape(baselineManifest string) error {
	reference, err := LoadBaselineManifest(baselineManifest)
	if err != nil {
		return err
	}
	if o.opts.ShapePath == "" {
		return errors.New("agentfleet: candidate requires the captured baseline shape")
	}
	shape, err := LoadCapturedShape(o.opts.ShapePath)
	if err != nil {
		return err
	}
	if shape.SHA256 != reference.ShapeSHA256 {
		return errors.New("agentfleet: candidate shape differs from the linked baseline")
	}
	o.opts.BaselineRunID = reference.RunID
	o.opts.BaselineManifestSHA256 = reference.ManifestSHA256
	o.opts.BaselineShapeSHA256 = reference.ShapeSHA256
	return nil
}

func (o *Orchestrator) RunCandidate(ctx context.Context, baselineManifest string) error {
	if err := o.linkBaselineShape(baselineManifest); err != nil {
		return err
	}
	return o.runFleet(ctx, "candidate")
}
