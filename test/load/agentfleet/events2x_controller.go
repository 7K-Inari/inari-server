package agentfleet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"strings"
	"time"
)

type MeasurementArmRequest struct {
	SchemaVersion           string    `json:"schemaVersion"`
	RunID                   string    `json:"runId"`
	GenerationID            string    `json:"generationId"`
	DatasetSHA256           string    `json:"datasetSha256"`
	ShapeSHA256             string    `json:"shapeSha256"`
	ShardIndex              int       `json:"shardIndex"`
	ShardCount              int       `json:"shardCount"`
	RequestedG0             time.Time `json:"requestedG0"`
	RequestedG1             time.Time `json:"requestedG1"`
	QuiescenceTimeoutMillis int64     `json:"quiescenceTimeoutMillis"`
}

type MeasurementStopRequest struct {
	SchemaVersion string `json:"schemaVersion"`
	RunID         string `json:"runId"`
	GenerationID  string `json:"generationId"`
}

type Events2xShardReport struct {
	ShardIndex    int       `json:"shardIndex"`
	ActualG0      time.Time `json:"actualG0"`
	ActualG1      time.Time `json:"actualG1"`
	ActiveSeconds float64   `json:"activeSeconds"`
	C0SHA256      string    `json:"c0Sha256"`
	C1SHA256      string    `json:"c1Sha256"`
}

type Events2xReport struct {
	Status                string                  `json:"status"`
	ClaimScope            string                  `json:"claimScope"`
	DatasetSHA256         string                  `json:"datasetSha256"`
	BaselineDatasetSHA256 string                  `json:"baselineDatasetSha256"`
	ShapeSHA256           string                  `json:"shapeSha256"`
	SamplerImageDigest    string                  `json:"samplerImageDigest"`
	TemplateSHA256        string                  `json:"templateSha256"`
	TargetRates           map[string]FamilyRate   `json:"targetRates"`
	AchievedRates         map[string]FamilyRate   `json:"achievedRates"`
	PayloadDistribution   map[string]PayloadStats `json:"payloadDistribution"`
	Shards                []Events2xShardReport   `json:"shards"`
	DrainStart            time.Time               `json:"drainStart"`
	DrainSeconds          float64                 `json:"drainSeconds"`
	Residuals             int                     `json:"residuals"`
	FirstBottleneck       string                  `json:"firstBottleneck"`
	BottleneckCandidates  []string                `json:"bottleneckCandidates,omitempty"`
	CapacityLimit         string                  `json:"capacityLimit"`
}

func measurementRequest(ctx context.Context, opts LiveOptions, shard int, path string, input, output any) (retErr error) {
	if shard < 0 || shard >= 4 {
		return errors.New("agentfleet: invalid measurement shard")
	}
	token, err := os.ReadFile(opts.Canary.ControlTokenFile)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(token)) == 0 {
		return errors.New("agentfleet: measurement control token is empty")
	}
	body, err := json.Marshal(input)
	if err != nil {
		return err
	}
	name := fmt.Sprintf("%s-shard-%d", opts.RunID, shard)
	address := fmt.Sprintf("127.0.0.1:%d", 18100+shard)
	process, err := StartDirectedProcess(ctx, "kubectl", "--namespace", ExpectedNamespace, "port-forward", "deployment/"+name, fmt.Sprintf("%d:8080", 18100+shard))
	if err != nil {
		return err
	}
	defer func() { _ = stopOwnedDirectedProcess(context.Background(), process) }()
	if err := waitDirectedTCP(ctx, process, address, 10*time.Second); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+address+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			retErr = errors.Join(retErr, closeErr)
		}
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("agentfleet: measurement %s returned HTTP %d", path, resp.StatusCode)
	}
	if output == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(output)
}

func reconcileFinalMeasurement(status MeasurementStatus, summaries []AgentSummary) error {
	if status.State != "FINAL" || status.EvidenceStatus != "FINAL" || !status.Finality || status.TimedOut || len(status.InvalidReasons) > 0 {
		return errors.New("agentfleet: closed generation is incomplete")
	}
	if status.ActualG0 == nil || status.ActualG1 == nil || status.ActiveSeconds <= 0 || status.ActualG1.Sub(*status.ActualG0).Seconds() != status.ActiveSeconds {
		return errors.New("agentfleet: activeSeconds does not equal actual G1-G0")
	}
	if status.C0 == nil || status.C1 == nil {
		return errors.New("agentfleet: final closed-epoch counters are missing")
	}
	for key, pending := range status.Pending {
		if pending != 0 {
			return fmt.Errorf("agentfleet: %s remains unquiesced", key)
		}
	}
	byCluster := map[string]MeasurementAgentCounters{}
	for _, summary := range summaries {
		byCluster[summary.ClusterID] = MeasurementAgentCounters{
			ClusterID: summary.ClusterID, Messages: summary.Messages, Bytes: summary.Bytes,
			SendErrors: summary.SendErrors, CommandEffects: summary.CommandEffects,
			UniqueCommands: summary.UniqueCommands, DuplicateEffects: summary.DuplicateEffects,
		}
	}
	for _, expected := range status.C1.Agents {
		actual, ok := byCluster[expected.ClusterID]
		if !ok {
			return errors.New("agentfleet: final summary is missing an agent")
		}
		if !maps.Equal(actual.Messages, expected.Messages) || !maps.Equal(actual.Bytes, expected.Bytes) ||
			actual.SendErrors != expected.SendErrors || actual.CommandEffects != expected.CommandEffects ||
			actual.UniqueCommands != expected.UniqueCommands || actual.DuplicateEffects != expected.DuplicateEffects {
			return errors.New("agentfleet: final summaries do not reconcile to C1")
		}
	}
	if len(byCluster) != len(status.C1.Agents) {
		return errors.New("agentfleet: final summary agent count differs from C1")
	}
	return nil
}

func (o *Orchestrator) runEvents2xGeneration(ctx context.Context) error {
	if o.events2xReport == nil || o.opts.Events2xEvidence == nil {
		return errors.New("agentfleet: events-2x report/evidence is not initialized")
	}
	if err := o.applySimulator(ctx, "S1"); err != nil {
		return err
	}
	o.events2xReport.DatasetSHA256 = o.fixture.Dataset.rawSHA256
	for family := range o.events2xReport.TargetRates {
		stats, err := payloadStats(*o.capturedShape, family)
		if err != nil {
			if family == "EVENT_TYPE_CAPABILITY_UPDATE" || family == "EVENT_TYPE_STATUS_UPDATE" {
				return err
			}
			continue
		}
		o.events2xReport.PayloadDistribution[family] = stats
	}
	generationID := o.opts.RunID + "-events-2x"
	g0 := time.Now().UTC().Add(10 * time.Second)
	g1 := g0.Add(time.Hour)
	for shard := 0; shard < 4; shard++ {
		arm := MeasurementArmRequest{
			SchemaVersion: MeasurementSchemaVersion, RunID: o.opts.RunID, GenerationID: generationID,
			DatasetSHA256: o.fixture.Dataset.rawSHA256, ShapeSHA256: o.fixture.Dataset.ShapeSHA256,
			ShardIndex: shard, ShardCount: 4, RequestedG0: g0, RequestedG1: g1, QuiescenceTimeoutMillis: 30000,
		}
		var status MeasurementStatus
		if err := measurementRequest(ctx, o.opts, shard, "/measurement/arm", arm, &status); err != nil {
			return fmt.Errorf("agentfleet: arm shard %d: %w", shard, err)
		}
	}
	timer := time.NewTimer(time.Until(g0))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	for next := g0; !time.Now().UTC().After(next); {
		if _, err := o.invokeAll(ctx, o.clusterIDs()); err != nil {
			return err
		}
		next = next.Add(150 * time.Second)
		if !next.Before(g1) {
			break
		}
		wait := time.NewTimer(time.Until(next))
		select {
		case <-ctx.Done():
			wait.Stop()
			return ctx.Err()
		case <-wait.C:
		}
	}
	for shard := 0; shard < 4; shard++ {
		stop := MeasurementStopRequest{SchemaVersion: MeasurementSchemaVersion, RunID: o.opts.RunID, GenerationID: generationID}
		var status MeasurementStatus
		if err := measurementRequest(ctx, o.opts, shard, "/measurement/stop-production", stop, &status); err != nil {
			return fmt.Errorf("agentfleet: stop shard %d: %w", shard, err)
		}
		summaries, err := o.shardSummaries(shard)
		if err != nil {
			return err
		}
		if err := reconcileFinalMeasurement(status, summaries); err != nil {
			return fmt.Errorf("agentfleet: shard %d finality: %w", shard, err)
		}
		o.events2xReport.Shards = append(o.events2xReport.Shards, Events2xShardReport{
			ShardIndex: shard, ActualG0: *status.ActualG0, ActualG1: *status.ActualG1, ActiveSeconds: status.ActiveSeconds,
			C0SHA256: status.C0.SHA256, C1SHA256: status.C1.SHA256,
		})
		for _, family := range []string{"EVENT_TYPE_CAPABILITY_UPDATE", "EVENT_TYPE_STATUS_UPDATE", "EVENT_TYPE_REPORT_ADDONS", "EVENT_TYPE_COMMAND_ACK", "EVENT_TYPE_COMMAND_NACK"} {
			epoch := ClosedEpochShard{ActiveSeconds: status.ActiveSeconds, C0: *status.C0, C1: *status.C1}
			rate, err := generationRate(epoch, family)
			if err != nil {
				return err
			}
			achieved := o.events2xReport.AchievedRates[family]
			achieved.MessagesPerSecond += rate.MessagesPerSecond
			achieved.BytesPerSecond += rate.BytesPerSecond
			o.events2xReport.AchievedRates[family] = achieved
		}
	}
	o.events2xReport.DrainStart = time.Now().UTC()
	return nil
}
