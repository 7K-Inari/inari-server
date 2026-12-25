package agentfleet

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

const EventRecoveryCase = "event-recovery"

// EventRecoveryExecution contains a sanitized result and its mandatory isolated
// cleanup evidence. Raw artifacts remain in the EvidenceStore.
type EventRecoveryExecution struct {
	Report            EventRecoveryReport
	Cleanup           CleanupEvidence
	ExternalArtifacts map[string]ArtifactReference
}

// EventRecoveryExecutor owns the TEST-ONLY isolated process composition.
type EventRecoveryExecutor interface {
	ExecuteEventRecovery(context.Context, LiveOptions) (EventRecoveryExecution, error)
}

// EventRecoveryExecutorFunc adapts a function for focused offline controls.
type EventRecoveryExecutorFunc func(context.Context, LiveOptions) (EventRecoveryExecution, error)

func (f EventRecoveryExecutorFunc) ExecuteEventRecovery(ctx context.Context, opts LiveOptions) (EventRecoveryExecution, error) {
	return f(ctx, opts)
}

// RunDisruption admits reviewed fault cases. Every static prerequisite is
// checked before preflight or the process executor is called.
func (o *Orchestrator) RunDisruption(ctx context.Context, caseName string) error {
	if caseName == DirectedStreamCase {
		return o.runDirectedStream(ctx)
	}
	if caseName != EventRecoveryCase {
		return fmt.Errorf("agentfleet: unsupported disruption case %q", caseName)
	}
	if !validRunID(o.opts.RunID) || o.opts.ArtifactRoot == "" || o.opts.DSN == "" || o.opts.ExternalArtifactBase == "" || o.opts.EventRecoveryCleanupCommand == "" || !filepath.IsAbs(o.opts.EventRecoveryCleanupCommand) {
		return errors.New("agentfleet: event recovery requires run ID, isolated DSN, artifact root, external evidence base and cleanup command")
	}
	if !exactHex(o.opts.Preflight.TargetSHA, 20) || !strings.HasPrefix(o.opts.Preflight.TargetImageDigest, "sha256:") || !exactHex(strings.TrimPrefix(o.opts.Preflight.TargetImageDigest, "sha256:"), 32) {
		return errors.New("agentfleet: event recovery requires exact target SHA and image digest")
	}
	if o.opts.EventRecoveryExecutor == nil {
		return errors.New("agentfleet: run-owned event recovery executor is required")
	}
	switch executor := o.opts.EventRecoveryExecutor.(type) {
	case *ProcessEventRecoveryExecutor:
		if executor == nil || executor.Metrics == nil {
			return errors.New("agentfleet: isolated recovery metric source is required before preflight")
		}
		if err := validateRecoveryBinary(executor.TestBinary); err != nil {
			return fmt.Errorf("agentfleet: recovery test binary: %w", err)
		}
		if err := validateRecoveryBinary(executor.ServerBinary); err != nil {
			return fmt.Errorf("agentfleet: ordinary server binary: %w", err)
		}
	}
	if err := RunPreflight(ctx, o.opts.Preflight, o.runner()); err != nil {
		return err
	}
	o.evidence = EvidenceStore{ArtifactRoot: o.opts.ArtifactRoot, RunID: o.opts.RunID, ExternalBase: o.opts.ExternalArtifactBase}
	o.artifacts = map[string]ArtifactReference{}
	if err := o.captureOriginalRestoration(ctx); err != nil {
		return err
	}
	execution, executeErr := o.opts.EventRecoveryExecutor.ExecuteEventRecovery(ctx, o.opts)
	o.verifyRestoration(context.Background(), &execution.Cleanup)
	if _, err := o.runner().Run(context.Background(), "kubectl", "--namespace", ExpectedNamespace, "rollout", "status", "deployment/inari-server", "--timeout=3m"); err != nil {
		execution.Cleanup.FinalHealth = false
	} else {
		execution.Cleanup.FinalHealth = true
	}
	for name, reference := range o.artifacts {
		if execution.ExternalArtifacts == nil {
			execution.ExternalArtifacts = map[string]ArtifactReference{}
		}
		execution.ExternalArtifacts[name] = reference
	}
	report := execution.Report
	manifest := RunManifest{
		SchemaVersion: "v1", RunID: o.opts.RunID, Mode: EventRecoveryCase,
		TargetSHA: o.opts.Preflight.TargetSHA, TargetImageDigest: o.opts.Preflight.TargetImageDigest,
		HarnessSHAs: o.opts.HarnessSHAs, EventRecovery: &report,
		Cleanup: execution.Cleanup, ExternalArtifacts: execution.ExternalArtifacts,
	}
	writeErr := o.writeManifest(manifest)
	if executeErr != nil {
		return errors.Join(executeErr, writeErr)
	}
	if report.Status != "PASS" {
		return errors.Join(errors.New("agentfleet: event recovery evidence gate did not pass"), writeErr)
	}
	if !execution.Cleanup.Complete() {
		return errors.Join(errors.New("agentfleet: event recovery cleanup/restoration is incomplete"), writeErr)
	}
	return writeErr
}

func (o *Orchestrator) runDirectedStream(ctx context.Context) error {
	if o.opts.ServerPodA == "" || o.opts.ServerPodB == "" || o.opts.ServerPodA == o.opts.ServerPodB {
		return errors.New("agentfleet: directed stream requires two distinct selected server pods")
	}
	if !validRunID(o.opts.RunID) || o.opts.ArtifactRoot == "" || o.opts.DSN == "" || o.opts.ExternalArtifactBase == "" {
		return errors.New("agentfleet: directed stream requires run ID, isolated DSN, artifact root and external evidence base")
	}
	if !exactHex(o.opts.Preflight.TargetSHA, 20) || !strings.HasPrefix(o.opts.Preflight.TargetImageDigest, "sha256:") || !exactHex(strings.TrimPrefix(o.opts.Preflight.TargetImageDigest, "sha256:"), 32) {
		return errors.New("agentfleet: directed stream requires exact target SHA and image digest")
	}
	if o.opts.DirectedExecutor == nil {
		return errors.New("agentfleet: directed stream executor is required")
	}
	switch executor := o.opts.DirectedExecutor.(type) {
	case *ProcessDirectedStreamExecutor:
		if executor == nil {
			return errors.New("agentfleet: directed stream executor is required")
		}
		if err := validateDirectedBinary(executor.AgentBinary, executor.AgentBinarySHA256); err != nil {
			return err
		}
	}
	o.opts.Preflight.Mode = DirectedStreamCase
	if err := RunPreflight(ctx, o.opts.Preflight, o.runner()); err != nil {
		return err
	}
	o.evidence = EvidenceStore{ArtifactRoot: o.opts.ArtifactRoot, RunID: o.opts.RunID, ExternalBase: o.opts.ExternalArtifactBase}
	o.artifacts = map[string]ArtifactReference{}
	if err := o.captureOriginalRestoration(ctx); err != nil {
		return err
	}
	execution, executeErr := o.opts.DirectedExecutor.ExecuteDirectedStream(ctx, o.opts)
	o.verifyRestoration(context.Background(), &execution.Cleanup)
	if _, err := o.runner().Run(context.Background(), "kubectl", "--namespace", ExpectedNamespace, "rollout", "status", "deployment/inari-server", "--timeout=3m"); err != nil {
		execution.Cleanup.FinalHealth = false
	} else {
		execution.Cleanup.FinalHealth = true
	}
	for name, reference := range o.artifacts {
		if execution.ExternalArtifacts == nil {
			execution.ExternalArtifacts = map[string]ArtifactReference{}
		}
		execution.ExternalArtifacts[name] = reference
	}
	report := execution.Report
	manifest := RunManifest{
		SchemaVersion: "v1", RunID: o.opts.RunID, Mode: DirectedStreamCase,
		TargetSHA: o.opts.Preflight.TargetSHA, TargetImageDigest: o.opts.Preflight.TargetImageDigest,
		HarnessSHAs: o.opts.HarnessSHAs, DirectedStream: &report,
		Cleanup: execution.Cleanup, ExternalArtifacts: execution.ExternalArtifacts,
	}
	writeErr := o.writeManifest(manifest)
	if executeErr != nil {
		return errors.Join(executeErr, writeErr)
	}
	if report.Status != "PASS" {
		return errors.Join(errors.New("agentfleet: directed stream evidence gate did not pass"), writeErr)
	}
	if err := EvaluateDirectedStreamReport(report); err != nil {
		return errors.Join(err, writeErr)
	}
	if !execution.Cleanup.Complete() {
		return errors.Join(errors.New("agentfleet: directed stream cleanup/restoration is incomplete"), writeErr)
	}
	return writeErr
}

// ProcessEventRecoveryExecutor is the ordinary process-based implementation.
// Its binary paths are supplied through the guarded live environment.
type ProcessEventRecoveryExecutor struct {
	TestBinary   string
	ServerBinary string
	Metrics      EventRecoveryMetricSource
}

func (p *ProcessEventRecoveryExecutor) ExecuteEventRecovery(ctx context.Context, opts LiveOptions) (EventRecoveryExecution, error) {
	return p.executeEventRecovery(ctx, opts)
}
