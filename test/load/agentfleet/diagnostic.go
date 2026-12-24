package agentfleet

import "context"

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
