package agentfleet

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	DirectedStreamCase      = "directed-stream"
	DirectedEndpointSchema  = "inari.agentfleet.directed-endpoint/v1"
	DirectedEndpointPurpose = "ownership-transport"
	DirectedClaimScope      = "directed-transport-only"
)

type DirectedEndpoint struct {
	SchemaVersion      string    `json:"schemaVersion"`
	Purpose            string    `json:"purpose"`
	RunID              string    `json:"runId"`
	DatasetSHA256      string    `json:"datasetSha256"`
	ShapeSHA256        string    `json:"shapeSha256"`
	TargetSHA          string    `json:"targetSha"`
	TargetImageDigest  string    `json:"targetImageDigest"`
	Namespace          string    `json:"namespace"`
	PublicControlPlane string    `json:"publicControlPlane"`
	EndpointID         string    `json:"endpointId"`
	ClusterID          string    `json:"clusterId"`
	ShardIndex         int       `json:"shardIndex"`
	ShardCount         int       `json:"shardCount"`
	Address            string    `json:"address"`
	ControlAddress     string    `json:"controlAddress"`
	TargetRefSHA256    string    `json:"targetRefSha256"`
	ExpiresAt          time.Time `json:"expiresAt"`
	RawSHA256          string    `json:"-"`
}

func exactLowerHex(value string, bytes int) bool {
	if len(value) != bytes*2 {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func directedPorts(endpointID string) (string, string, bool) {
	switch endpointID {
	case "server-a":
		return "http://127.0.0.1:18301", "127.0.0.1:18401", true
	case "server-b":
		return "http://127.0.0.1:18302", "127.0.0.1:18402", true
	default:
		return "", "", false
	}
}

func validateDirectedEndpoint(endpoint DirectedEndpoint, now time.Time) error {
	if endpoint.SchemaVersion != DirectedEndpointSchema || endpoint.Purpose != DirectedEndpointPurpose {
		return errors.New("agentfleet: invalid directed endpoint schema or purpose")
	}
	if !validRunID(endpoint.RunID) || endpoint.Namespace != ExpectedNamespace || endpoint.PublicControlPlane != "https://"+ExpectedAgentIngress {
		return errors.New("agentfleet: invalid directed run or disposable target")
	}
	if !exactLowerHex(endpoint.DatasetSHA256, 32) || !exactLowerHex(endpoint.ShapeSHA256, 32) || !exactLowerHex(endpoint.TargetRefSHA256, 32) || !exactLowerHex(endpoint.RawSHA256, 32) {
		return errors.New("agentfleet: invalid directed mapping or target reference digest")
	}
	if !exactLowerHex(endpoint.TargetSHA, 20) || !strings.HasPrefix(endpoint.TargetImageDigest, "sha256:") || !exactLowerHex(strings.TrimPrefix(endpoint.TargetImageDigest, "sha256:"), 32) {
		return errors.New("agentfleet: invalid directed target identity")
	}
	if endpoint.ClusterID == "" || endpoint.ShardCount != 100 || endpoint.ShardIndex < 0 || endpoint.ShardIndex >= endpoint.ShardCount {
		return errors.New("agentfleet: directed endpoint requires one release-profile cluster shard")
	}
	address, controlAddress, ok := directedPorts(endpoint.EndpointID)
	if !ok || endpoint.Address != address || endpoint.ControlAddress != controlAddress {
		return errors.New("agentfleet: directed endpoint has a non-allowlisted address")
	}
	if endpoint.ExpiresAt.IsZero() || !endpoint.ExpiresAt.After(now) {
		return errors.New("agentfleet: directed endpoint is expired")
	}
	return nil
}

func ValidateDirectedEndpointPair(a, b DirectedEndpoint, now time.Time) error {
	if err := validateDirectedEndpoint(a, now); err != nil {
		return fmt.Errorf("server-a: %w", err)
	}
	if err := validateDirectedEndpoint(b, now); err != nil {
		return fmt.Errorf("server-b: %w", err)
	}
	if a.EndpointID != "server-a" || b.EndpointID != "server-b" {
		return errors.New("agentfleet: directed pair must be ordered server-a/server-b")
	}
	if a.RunID != b.RunID || a.DatasetSHA256 != b.DatasetSHA256 || a.ShapeSHA256 != b.ShapeSHA256 ||
		a.TargetSHA != b.TargetSHA || a.TargetImageDigest != b.TargetImageDigest || a.ClusterID != b.ClusterID ||
		a.ShardIndex != b.ShardIndex || a.ShardCount != b.ShardCount || !a.ExpiresAt.Equal(b.ExpiresAt) {
		return errors.New("agentfleet: directed pair inputs are not bound to the same case")
	}
	if a.Address == b.Address || a.ControlAddress == b.ControlAddress || a.TargetRefSHA256 == b.TargetRefSHA256 || a.RawSHA256 == b.RawSHA256 {
		return errors.New("agentfleet: directed pair targets and mapping digests must be distinct")
	}
	return nil
}

type DirectedOwnerObservation struct {
	Sequence                int       `json:"sequence"`
	EndpointID              string    `json:"endpointId"`
	OwnerMatched            bool      `json:"ownerMatched"`
	Live                    bool      `json:"live"`
	SessionGenerationSHA256 string    `json:"sessionGenerationSha256"`
	ObservedAt              time.Time `json:"observedAt"`
}

type DirectedStreamReport struct {
	Status                 string                         `json:"status"`
	ClaimScope             string                         `json:"claimScope"`
	OwnershipGateSatisfied bool                           `json:"ownershipGateSatisfied"`
	DatasetSHA256          string                         `json:"datasetSha256"`
	ShapeSHA256            string                         `json:"shapeSha256"`
	AgentBinarySHA256      string                         `json:"agentBinarySha256"`
	MappingSHA256          map[string]string              `json:"mappingSha256"`
	Observations           []DirectedOwnerObservation     `json:"observations"`
	RealConnectionCount    int                            `json:"realConnectionCount"`
	RealMessageCount       int                            `json:"realMessageCount"`
	DistinctTargetProof    bool                           `json:"distinctTargetProof"`
	ServiceMetrics         *DirectedServiceMetricEvidence `json:"serviceMetrics,omitempty"`
}

type DirectedStreamExecution struct {
	Report            DirectedStreamReport
	Cleanup           CleanupEvidence
	ExternalArtifacts map[string]ArtifactReference
}

type DirectedStreamExecutor interface {
	ExecuteDirectedStream(context.Context, LiveOptions) (DirectedStreamExecution, error)
}

type DirectedStreamExecutorFunc func(context.Context, LiveOptions) (DirectedStreamExecution, error)

func (f DirectedStreamExecutorFunc) ExecuteDirectedStream(ctx context.Context, opts LiveOptions) (DirectedStreamExecution, error) {
	return f(ctx, opts)
}

func EvaluateDirectedStreamReport(report DirectedStreamReport) error {
	if report.ClaimScope != DirectedClaimScope || report.OwnershipGateSatisfied {
		return errors.New("agentfleet: directed transport cannot satisfy the ownership gate")
	}
	if report.Status != "PASS" {
		return fmt.Errorf("agentfleet: directed stream status is %s", report.Status)
	}
	if !exactLowerHex(report.DatasetSHA256, 32) || !exactLowerHex(report.ShapeSHA256, 32) || !exactLowerHex(report.AgentBinarySHA256, 32) {
		return errors.New("agentfleet: directed report lacks dataset/shape/binary provenance")
	}
	if len(report.MappingSHA256) != 2 || !exactLowerHex(report.MappingSHA256["server-a"], 32) || !exactLowerHex(report.MappingSHA256["server-b"], 32) || report.MappingSHA256["server-a"] == report.MappingSHA256["server-b"] {
		return errors.New("agentfleet: directed report requires two distinct mapping digests")
	}
	if len(report.Observations) != 2 {
		return errors.New("agentfleet: directed report requires ordered A then B owner observations")
	}
	first, second := report.Observations[0], report.Observations[1]
	if first.Sequence != 1 || first.EndpointID != "server-a" || second.Sequence != 2 || second.EndpointID != "server-b" ||
		!first.OwnerMatched || !first.Live || !second.OwnerMatched || !second.Live ||
		!exactLowerHex(first.SessionGenerationSHA256, 32) || !exactLowerHex(second.SessionGenerationSHA256, 32) ||
		first.SessionGenerationSHA256 == second.SessionGenerationSHA256 || first.ObservedAt.IsZero() || second.ObservedAt.Before(first.ObservedAt) {
		return errors.New("agentfleet: directed owner observations do not prove distinct ordered live generations")
	}
	if report.RealConnectionCount < 2 || report.RealMessageCount <= 0 || !report.DistinctTargetProof {
		return errors.New("agentfleet: directed report lacks real protocol/distinct-target evidence")
	}
	return nil
}
