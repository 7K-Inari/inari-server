package agentfleet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/7K-Inari/inari-server/internal/db"
)

type ProcessDirectedStreamExecutor struct {
	AgentBinary       string
	AgentBinarySHA256 string
}

func validateDirectedBinary(path, expectedSHA string) error {
	if !filepath.IsAbs(path) || !exactLowerHex(expectedSHA, 32) {
		return errors.New("agentfleet: absolute agent binary path and exact digest are required")
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("agentfleet: agent binary is not a regular file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != expectedSHA {
		return errors.New("agentfleet: agent binary digest mismatch")
	}
	return nil
}

type directedLeg struct {
	endpoint       DirectedEndpoint
	binding        DirectedPodBinding
	forward        *DirectedProcess
	metricsForward *DirectedProcess
	metricsAddress string
	agent          *DirectedProcess
	summary        AgentSummary
	observation    DirectedSessionObservation
}

func directedBindingEqual(a, b DirectedPodBinding) bool {
	return a.PodName == b.PodName && a.PodUID == b.PodUID && a.OwnerInstance == b.OwnerInstance &&
		a.ContainerID == b.ContainerID && a.HTTPPort == b.HTTPPort && a.MetricsPort == b.MetricsPort && a.ImageDigest == b.ImageDigest && a.TargetRefSHA256 == b.TargetRefSHA256
}

func (p *ProcessDirectedStreamExecutor) startLeg(ctx context.Context, opts LiveOptions, database *db.DB, binding DirectedPodBinding, endpoint DirectedEndpoint, endpointPath string) (leg *directedLeg, retErr error) {
	leg = &directedLeg{endpoint: endpoint, binding: binding}
	defer func() {
		if retErr != nil {
			_ = stopDirectedLeg(context.Background(), leg)
		}
	}()
	localAddress := strings.TrimPrefix(endpoint.Address, "http://")
	forward, err := StartDirectedProcess(ctx, "kubectl",
		"--context", opts.Preflight.ExpectedContext,
		"--namespace", ExpectedNamespace,
		"port-forward", "--address", "127.0.0.1", "pod/"+binding.PodName,
		fmt.Sprintf("%s:%d", localAddress, binding.HTTPPort),
	)
	if err != nil {
		return nil, err
	}
	leg.forward = forward
	if err := waitDirectedTCP(ctx, forward, localAddress, 10*time.Second); err != nil {
		return nil, err
	}
	metricsAddress, _ := directedMetricsAddress(endpoint.EndpointID)
	metricsForward, err := StartDirectedProcess(ctx, "kubectl",
		"--context", opts.Preflight.ExpectedContext,
		"--namespace", ExpectedNamespace,
		"port-forward", "--address", "127.0.0.1", "pod/"+binding.PodName,
		fmt.Sprintf("%s:%d", metricsAddress, binding.MetricsPort),
	)
	if err != nil {
		return nil, err
	}
	leg.metricsForward = metricsForward
	leg.metricsAddress = metricsAddress
	if err := waitDirectedTCP(ctx, metricsForward, metricsAddress, 10*time.Second); err != nil {
		return nil, err
	}
	agent, err := StartDirectedProcess(ctx, p.AgentBinary,
		"directed-run",
		"--dataset", filepath.Join(filepath.Dir(endpointPath), "dataset.json"),
		"--identities", filepath.Join(filepath.Dir(endpointPath), "identity.json"),
		"--control-token-file", opts.Canary.ControlTokenFile,
		"--endpoint-map", endpointPath,
	)
	if err != nil {
		return nil, err
	}
	leg.agent = agent
	summary, err := waitDirectedSummary(ctx, endpoint.ControlAddress, opts.Canary.ControlTokenFile, 30*time.Second)
	if err != nil {
		return nil, err
	}
	leg.summary = summary
	observation, err := waitDirectedOwner(ctx, database, endpoint.ClusterID, binding.OwnerInstance, 30*time.Second)
	if err != nil {
		return nil, err
	}
	leg.observation = observation
	return leg, nil
}

func stopOwnedDirectedProcess(ctx context.Context, process *DirectedProcess) error {
	if process == nil {
		return nil
	}
	wasAlive := process.Alive()
	err := process.Stop(ctx)
	if err == nil {
		return nil
	}
	var exitErr *exec.ExitError
	if wasAlive && errors.As(err, &exitErr) {
		return nil // An intentional stop may end by signal; that is not a crash.
	}
	return err
}

func stopDirectedLeg(ctx context.Context, leg *directedLeg) error {
	if leg == nil {
		return nil
	}
	return errors.Join(stopOwnedDirectedProcess(ctx, leg.agent), stopOwnedDirectedProcess(ctx, leg.metricsForward), stopOwnedDirectedProcess(ctx, leg.forward))
}

func waitDirectedServiceEvidence(ctx context.Context, database *db.DB, addressA, addressB string) (*DirectedServiceMetricEvidence, error) {
	client := &http.Client{Timeout: 5 * time.Second}
	deadline := time.Now().Add(20 * time.Second)
	var lastErr error
	for {
		a, errA := scrapeDirectedServiceMetrics(ctx, client, "server-a", addressA)
		b, errB := scrapeDirectedServiceMetrics(ctx, client, "server-b", addressB)
		lastErr = errors.Join(errA, errB)
		if lastErr == nil {
			databaseCount, err := countLiveAgentSessions(ctx, database)
			if err != nil {
				return nil, err
			}
			summary := summarizeDirectedServiceMetrics([]ServiceEndpointEvidence{a, b}, databaseCount)
			if summary.GlobalMatchesDB && summary.GlobalValuesAgree && summary.StaleLocalDrained && summary.OwnershipObserved {
				return &summary, nil
			}
			lastErr = errors.New("agentfleet: directed service metrics have not converged with DB and ownership evidence")
		}
		if time.Now().After(deadline) {
			return nil, lastErr
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func (p *ProcessDirectedStreamExecutor) ExecuteDirectedStream(ctx context.Context, opts LiveOptions) (execution DirectedStreamExecution, retErr error) {
	execution.Report = DirectedStreamReport{Status: "FAIL", ClaimScope: DirectedClaimScope, OwnershipGateSatisfied: false}
	execution.Cleanup = CleanupEvidence{GeneratorsStopped: false, IdentitiesDeleted: false, FixturesDeleted: false, TuplesDeleted: false}
	if err := validateDirectedBinary(p.AgentBinary, p.AgentBinarySHA256); err != nil {
		return execution, err
	}
	shape, err := LoadCapturedShape(opts.ShapePath)
	if err != nil {
		return execution, err
	}
	full, err := GenerateFleet(shape, opts.RunID, opts.OrgID)
	if err != nil {
		return execution, err
	}
	runner := opts.Runner
	if runner == nil {
		runner = ExecRunner{}
	}
	bindingA, err := resolveDirectedPod(ctx, runner, opts.RunID, "server-a", opts.ServerPodA, opts.Preflight.TargetImageDigest)
	if err != nil {
		return execution, err
	}
	bindingB, err := resolveDirectedPod(ctx, runner, opts.RunID, "server-b", opts.ServerPodB, opts.Preflight.TargetImageDigest)
	if err != nil {
		return execution, err
	}
	if err := ValidateDirectedBindingPair(bindingA, bindingB); err != nil {
		return execution, err
	}
	database, err := db.Connect(ctx, opts.DSN)
	if err != nil {
		return execution, err
	}
	defer database.Close()
	if err := database.Migrate(ctx); err != nil {
		return execution, err
	}
	filtered, err := filterDirectedFixture(full, full.Clusters[0].ID)
	if err != nil {
		return execution, err
	}
	workdir := filepath.Join(opts.ArtifactRoot, "raw", opts.RunID, "directed-work")
	evidence := EvidenceStore{ArtifactRoot: opts.ArtifactRoot, RunID: opts.RunID, ExternalBase: opts.ExternalArtifactBase}
	execution.ExternalArtifacts = map[string]ArtifactReference{}
	var legA, legB *directedLeg
	keycloak := NewKeycloakManager(opts.Keycloak)
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		stopErrors := errors.Join(stopDirectedLeg(cleanupCtx, legB), stopDirectedLeg(cleanupCtx, legA))
		execution.Cleanup.GeneratorsStopped = stopErrors == nil
		if stopErrors != nil {
			execution.Cleanup.Residuals = append(execution.Cleanup.Residuals, stopErrors.Error())
			retErr = errors.Join(retErr, stopErrors)
		}
		identityErrors := []error{}
		for _, cluster := range filtered.Clusters {
			if err := keycloak.DeleteClient(cleanupCtx, cluster.KeycloakClientID); err != nil {
				identityErrors = append(identityErrors, err)
			}
		}
		if err := keycloak.DeleteClient(cleanupCtx, filtered.Extension.ClientID); err != nil {
			identityErrors = append(identityErrors, err)
		}
		identityErr := errors.Join(identityErrors...)
		execution.Cleanup.IdentitiesDeleted = identityErr == nil
		if identityErr != nil {
			execution.Cleanup.Residuals = append(execution.Cleanup.Residuals, identityErr.Error())
			retErr = errors.Join(retErr, identityErr)
		}
		if err := opts.OpenFGA.Write(cleanupCtx, ParentAssignments(filtered), true); err != nil {
			execution.Cleanup.Residuals = append(execution.Cleanup.Residuals, err.Error())
			retErr = errors.Join(retErr, err)
		} else {
			execution.Cleanup.TuplesDeleted = true
		}
		if err := DeleteFixture(cleanupCtx, database, filtered); err != nil {
			execution.Cleanup.Residuals = append(execution.Cleanup.Residuals, err.Error())
			retErr = errors.Join(retErr, err)
		} else {
			execution.Cleanup.FixturesDeleted = true
		}
		if legA != nil && legB != nil {
			raw, err := json.Marshal(map[string]any{
				"bindings":       []DirectedPodBinding{bindingA, bindingB},
				"observations":   []DirectedSessionObservation{legA.observation, legB.observation},
				"summaries":      []AgentSummary{legA.summary, legB.summary},
				"serviceMetrics": execution.Report.ServiceMetrics,
			})
			if err == nil {
				if reference, writeErr := evidence.Write("directed-stream/evidence.json", raw); writeErr == nil {
					execution.ExternalArtifacts["directed-stream/evidence"] = reference
				} else {
					retErr = errors.Join(retErr, writeErr)
				}
			}
		}
		if err := os.RemoveAll(workdir); err != nil {
			execution.Cleanup.Residuals = append(execution.Cleanup.Residuals, err.Error())
			retErr = errors.Join(retErr, err)
		}
		if retErr == nil && execution.Cleanup.GeneratorsStopped && execution.Cleanup.IdentitiesDeleted && execution.Cleanup.FixturesDeleted && execution.Cleanup.TuplesDeleted {
			execution.Report.Status = "PASS"
		}
	}()
	if err := SeedFixture(ctx, database, filtered); err != nil {
		return execution, err
	}
	identities, err := keycloak.ProvisionClusters(ctx, filtered)
	if err != nil {
		return execution, err
	}
	if _, err := keycloak.ProvisionExtension(ctx, filtered); err != nil {
		return execution, err
	}
	inputs, err := PrepareDirectedRunInputs(workdir, full, identities, bindingA, bindingB, opts.Preflight.TargetSHA, opts.Preflight.TargetImageDigest, time.Now().UTC().Add(3*time.Minute))
	if err != nil {
		return execution, err
	}
	if err := opts.OpenFGA.Write(ctx, ParentAssignments(filtered), false); err != nil {
		return execution, err
	}
	legA, err = p.startLeg(ctx, opts, database, bindingA, inputs.EndpointA, inputs.EndpointAPath)
	if err != nil {
		return execution, err
	}
	legB, err = p.startLeg(ctx, opts, database, bindingB, inputs.EndpointB, inputs.EndpointBPath)
	if err != nil {
		return execution, err
	}
	if !legA.agent.Alive() || !legB.agent.Alive() || !legA.forward.Alive() || !legB.forward.Alive() || !legA.metricsForward.Alive() || !legB.metricsForward.Alive() {
		return execution, errors.New("agentfleet: a directed child exited before evidence completion")
	}
	currentA, err := resolveDirectedPod(ctx, runner, opts.RunID, "server-a", opts.ServerPodA, opts.Preflight.TargetImageDigest)
	if err != nil {
		return execution, err
	}
	currentB, err := resolveDirectedPod(ctx, runner, opts.RunID, "server-b", opts.ServerPodB, opts.Preflight.TargetImageDigest)
	if err != nil {
		return execution, err
	}
	if !directedBindingEqual(bindingA, currentA) || !directedBindingEqual(bindingB, currentB) {
		return execution, errors.New("agentfleet: selected pod identity or digest changed during the probe")
	}
	current, err := observeDirectedSession(ctx, database, inputs.EndpointB.ClusterID)
	if err != nil {
		return execution, err
	}
	if current.SessionID != legB.observation.SessionID || current.OwnerInstance != bindingB.OwnerInstance {
		return execution, errors.New("agentfleet: ownership changed again before controlled stop")
	}
	serviceMetrics, err := waitDirectedServiceEvidence(ctx, database, legA.metricsAddress, legB.metricsAddress)
	if err != nil {
		return execution, err
	}
	execution.Report.ServiceMetrics = serviceMetrics
	execution.Report.DatasetSHA256 = inputs.DatasetSHA256
	execution.Report.ShapeSHA256 = inputs.EndpointA.ShapeSHA256
	execution.Report.AgentBinarySHA256 = p.AgentBinarySHA256
	execution.Report.MappingSHA256 = inputs.mappingDigests()
	execution.Report.Observations = []DirectedOwnerObservation{
		{Sequence: 1, EndpointID: "server-a", OwnerMatched: true, Live: legA.observation.Live, SessionGenerationSHA256: legA.observation.GenerationSHA256(), ObservedAt: legA.observation.ObservedAt},
		{Sequence: 2, EndpointID: "server-b", OwnerMatched: true, Live: legB.observation.Live, SessionGenerationSHA256: legB.observation.GenerationSHA256(), ObservedAt: legB.observation.ObservedAt},
	}
	execution.Report.RealConnectionCount = legA.summary.Connections + legB.summary.Connections
	execution.Report.RealMessageCount = directedMessageCount(legA.summary) + directedMessageCount(legB.summary)
	execution.Report.DistinctTargetProof = true
	return execution, nil
}
