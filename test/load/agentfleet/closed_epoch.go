package agentfleet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type closedEpochShardArtifact struct {
	Status                  MeasurementStatus `json:"status"`
	Summaries               []AgentSummary    `json:"summaries"`
	StopRoundTripSeconds    float64           `json:"stopRoundTripSeconds"`
	ClockUncertaintySeconds float64           `json:"clockUncertaintySeconds"`
}

func simulatorImageDigest(reference string) (string, error) {
	const marker = "@sha256:"
	index := strings.LastIndex(reference, marker)
	if index <= 0 || len(reference[index+len(marker):]) != sha256.Size*2 {
		return "", errors.New("agentfleet: simulator image must pin @sha256 with 64 lowercase hex characters")
	}
	digest := reference[index+len(marker):]
	if !exactLowerHex(digest, sha256.Size) {
		return "", errors.New("agentfleet: simulator image digest is invalid")
	}
	return digest, nil
}

func (o *Orchestrator) armS1ClosedEpoch(ctx context.Context, scenario Scenario) (time.Time, time.Time, error) {
	if scenario.ID != "S1" || scenario.DurationSeconds != 3600 {
		return time.Time{}, time.Time{}, errors.New("agentfleet: closed-epoch capture requires the fixed one-hour S1 scenario")
	}
	if o.fixture == nil || o.capturedShape == nil {
		return time.Time{}, time.Time{}, errors.New("agentfleet: closed-epoch fixture/shape is not initialized")
	}
	generationID := o.opts.RunID + "-s1-closed-epoch"
	g0 := time.Now().UTC().Add(10 * time.Second)
	g1 := g0.Add(time.Duration(scenario.DurationSeconds) * time.Second)
	for shard := 0; shard < 4; shard++ {
		arm := MeasurementArmRequest{
			SchemaVersion: MeasurementSchemaVersion, RunID: o.opts.RunID, GenerationID: generationID,
			DatasetSHA256: o.fixture.Dataset.rawSHA256, ShapeSHA256: o.fixture.Dataset.ShapeSHA256,
			ShardIndex: shard, ShardCount: 4, RequestedG0: g0, RequestedG1: g1, QuiescenceTimeoutMillis: 30000,
		}
		var status MeasurementStatus
		if err := measurementRequest(ctx, o.opts, shard, "/measurement/arm", arm, &status); err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("agentfleet: arm S1 closed epoch shard %d: %w", shard, err)
		}
		if status.State != "ARMED" || !status.RequestedG0.Equal(g0) || !status.RequestedG1.Equal(g1) {
			return time.Time{}, time.Time{}, fmt.Errorf("agentfleet: shard %d returned mismatched armed boundaries", shard)
		}
	}
	return g0, g1, nil
}

func (o *Orchestrator) closedEpochTargetIdentity() (string, string, error) {
	sha := o.opts.Preflight.TargetSHA
	digest := o.opts.Preflight.TargetImageDigest
	if o.mode == "" || o.mode == "pre-cleanup-baseline" {
		sha = o.opts.Preflight.BaselineSHA
		digest = o.opts.Preflight.BaselineImageDigest
	}
	if !exactLowerHex(sha, 20) || !strings.HasPrefix(digest, "sha256:") || !exactLowerHex(strings.TrimPrefix(digest, "sha256:"), 32) {
		return "", "", errors.New("agentfleet: closed-epoch target source/image identity is incomplete")
	}
	return sha, strings.TrimPrefix(digest, "sha256:"), nil
}

func (o *Orchestrator) captureS1ClosedEpoch(ctx context.Context, result *ScenarioResult, requestedG0, requestedG1 time.Time) error {
	wait := time.NewTimer(time.Until(requestedG1))
	defer wait.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-wait.C:
	}
	generationID := o.opts.RunID + "-s1-closed-epoch"
	evidence := ClosedEpochEvidence{
		SchemaVersion: ClosedEpochSchemaVersion, RunID: o.opts.RunID,
		DatasetSHA256: o.fixture.Dataset.rawSHA256, ShapeSHA256: o.fixture.Dataset.ShapeSHA256,
		SourceSHA: o.opts.HarnessSHAs["inari-server"],
	}
	var err error
	evidence.TargetSHA, evidence.TargetImageDigest, err = o.closedEpochTargetIdentity()
	if err != nil {
		return err
	}
	evidence.SamplerImageDigest, err = simulatorImageDigest(o.opts.SimulatorImage)
	if err != nil {
		return err
	}
	template, err := os.ReadFile(filepath.Join("test", "load", "agentfleet", "manifests", "simulator.yaml"))
	if err != nil {
		return err
	}
	templateDigest := sha256.Sum256(template)
	evidence.TemplateSHA256 = hex.EncodeToString(templateDigest[:])
	for shard := 0; shard < 4; shard++ {
		stop := MeasurementStopRequest{SchemaVersion: MeasurementSchemaVersion, RunID: o.opts.RunID, GenerationID: generationID}
		started := time.Now().UTC()
		var status MeasurementStatus
		if err := measurementRequest(ctx, o.opts, shard, "/measurement/stop-production", stop, &status); err != nil {
			return fmt.Errorf("agentfleet: stop S1 closed epoch shard %d: %w", shard, err)
		}
		roundTrip := time.Since(started).Seconds()
		if !status.RequestedG0.Equal(requestedG0) || !status.RequestedG1.Equal(requestedG1) || status.ActualG1 == nil || status.ActualG1.Before(requestedG1) {
			return fmt.Errorf("agentfleet: shard %d closed before or outside the requested epoch", shard)
		}
		summaries, err := o.shardSummaries(shard)
		if err != nil {
			return err
		}
		if err := reconcileFinalMeasurement(status, summaries); err != nil {
			return fmt.Errorf("agentfleet: S1 shard %d finality: %w", shard, err)
		}
		if err := validateSnapshot(*status.C0); err != nil {
			return fmt.Errorf("agentfleet: S1 shard %d C0: %w", shard, err)
		}
		if err := validateSnapshot(*status.C1); err != nil {
			return fmt.Errorf("agentfleet: S1 shard %d C1: %w", shard, err)
		}
		raw := closedEpochShardArtifact{Status: status, Summaries: summaries, StopRoundTripSeconds: roundTrip, ClockUncertaintySeconds: roundTrip}
		name := fmt.Sprintf("closed-epoch-shard-%d", shard)
		if err := o.recordEvidence(result, "S1", name, raw); err != nil {
			return err
		}
		evidence.Shards = append(evidence.Shards, ClosedEpochShard{
			ShardIndex: shard, RequestedG0: requestedG0, RequestedG1: requestedG1,
			ActualG0: *status.ActualG0, ActualG1: *status.ActualG1, ActiveSeconds: status.ActiveSeconds,
			ClockUncertaintySeconds: roundTrip, Finality: status.Finality, C0: *status.C0, C1: *status.C1,
			Evidence: o.artifacts["S1/"+name],
		})
	}
	if err := o.recordEvidence(result, "S1", "closed-epoch", evidence); err != nil {
		return err
	}
	path := filepath.Join(o.opts.ArtifactRoot, "raw", o.opts.RunID, "S1", "closed-epoch.json")
	if _, err := LoadClosedEpochEvidence(path); err != nil {
		return fmt.Errorf("agentfleet: authenticated S1 closed-epoch package failed self-validation: %w", err)
	}
	return nil
}
