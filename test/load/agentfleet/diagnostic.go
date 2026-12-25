package agentfleet

import (
	"context"
	"errors"
	"strings"
)

func Diagnostic200Scenarios() []Scenario {
	return []Scenario{{
		ID: "S2", DurationSeconds: 300, Agents: 200, Instances: 10000, ActiveSyncs: 100,
		APIRate: 50, APIReadP95MS: 500, APIReadP99MS: 2000,
		AckP95MS: 2000, AckP99MS: 5000, SyncTimeoutSeconds: 120,
	}}
}

func (o *Orchestrator) RunDiagnostic200(ctx context.Context, baselineManifest string) error {
	if err := o.linkBaselineShape(baselineManifest); err != nil {
		return err
	}
	o.opts.Profile = DatasetProfileDiagnostic200
	o.opts.Scenarios = Diagnostic200Scenarios()
	o.opts.Preflight.RequiredAgents = 200
	return o.runFleet(ctx, "diagnostic-200")
}

func applyEventRateMultiplier(dataset *Dataset, multiplier int) error {
	if dataset == nil {
		return errors.New("agentfleet: dataset is required for rate scaling")
	}
	if multiplier != 2 {
		return errors.New("agentfleet: only the fixed events-2x multiplier is supported")
	}
	dataset.CapabilityIntervalSeconds /= 2
	dataset.StatusIntervalSeconds /= 2
	if dataset.CapabilityIntervalSeconds <= 0 || dataset.StatusIntervalSeconds <= 0 {
		return errors.New("agentfleet: events-2x intervals must remain positive")
	}
	return nil
}

func (o *Orchestrator) RunDiagnosticEvents2x(ctx context.Context, baselineManifest, evidencePath string) error {
	evidence, err := LoadClosedEpochEvidence(evidencePath)
	if err != nil {
		return err
	}
	if err := o.linkBaselineShape(baselineManifest); err != nil {
		return err
	}
	if evidence.ShapeSHA256 != o.opts.BaselineShapeSHA256 || evidence.TargetSHA != o.opts.Preflight.TargetSHA || evidence.TargetImageDigest != strings.TrimPrefix(o.opts.Preflight.TargetImageDigest, "sha256:") {
		return errors.New("agentfleet: events-2x evidence does not match the locked shape/target")
	}
	o.opts.Events2xEvidence = evidence
	o.events2xReport = &Events2xReport{
		Status: "INCOMPLETE", ClaimScope: "diagnostic-only",
		BaselineDatasetSHA256: evidence.DatasetSHA256, ShapeSHA256: evidence.ShapeSHA256,
		SamplerImageDigest: evidence.SamplerImageDigest, TemplateSHA256: evidence.TemplateSHA256,
		TargetRates: map[string]FamilyRate{}, AchievedRates: map[string]FamilyRate{}, PayloadDistribution: map[string]PayloadStats{},
		FirstBottleneck: "not_observed", CapacityLimit: "not_reached",
	}
	for _, family := range []string{"EVENT_TYPE_CAPABILITY_UPDATE", "EVENT_TYPE_STATUS_UPDATE", "EVENT_TYPE_REPORT_ADDONS", "EVENT_TYPE_COMMAND_ACK", "EVENT_TYPE_COMMAND_NACK"} {
		rate, err := targetRate(evidence, family)
		if err != nil {
			return err
		}
		o.events2xReport.TargetRates[family] = rate
	}
	o.opts.Profile = DatasetProfileRelease
	o.opts.EventRateMultiplier = 2
	o.opts.Preflight.RequiredAgents = 100
	o.opts.Scenarios = nil
	return o.runFleet(ctx, DiagnosticEvents2x)
}
