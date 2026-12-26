package agentfleet

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	DiagnosticEvents2x       = "diagnostic-events-2x"
	ClosedEpochSchemaVersion = "inari.agentfleet.closed-epoch-evidence/v1"
	MeasurementSchemaVersion = "inari.agentfleet.closed-generation/v1"
)

type MeasurementAgentCounters struct {
	ClusterID        string           `json:"clusterId"`
	Messages         map[string]int64 `json:"messages"`
	Bytes            map[string]int64 `json:"bytes"`
	SendErrors       int              `json:"sendErrors"`
	CommandEffects   int              `json:"commandEffects"`
	UniqueCommands   int              `json:"uniqueCommands"`
	DuplicateEffects int              `json:"duplicateEffects"`
}

type MeasurementSnapshot struct {
	CapturedAt time.Time                  `json:"capturedAt"`
	Agents     []MeasurementAgentCounters `json:"agents"`
	SHA256     string                     `json:"sha256"`
}

type MeasurementStatus struct {
	SchemaVersion           string               `json:"schemaVersion"`
	RunID                   string               `json:"runId"`
	GenerationID            string               `json:"generationId"`
	ProcessID               string               `json:"processId"`
	DatasetSHA256           string               `json:"datasetSha256"`
	ShapeSHA256             string               `json:"shapeSha256"`
	ShardIndex              int                  `json:"shardIndex"`
	ShardCount              int                  `json:"shardCount"`
	State                   string               `json:"state"`
	EvidenceStatus          string               `json:"evidenceStatus"`
	Finality                bool                 `json:"finality"`
	RequestedG0             time.Time            `json:"requestedG0"`
	RequestedG1             time.Time            `json:"requestedG1"`
	ActualG0                *time.Time           `json:"actualG0,omitempty"`
	ActualG1                *time.Time           `json:"actualG1,omitempty"`
	ActiveSeconds           float64              `json:"activeSeconds,omitempty"`
	QuiescenceTimeoutMillis int64                `json:"quiescenceTimeoutMillis,omitempty"`
	TimedOut                bool                 `json:"timedOut,omitempty"`
	C0                      *MeasurementSnapshot `json:"c0,omitempty"`
	C1                      *MeasurementSnapshot `json:"c1,omitempty"`
	Accepted                map[string]int       `json:"accepted"`
	Completed               map[string]int       `json:"completed"`
	Rejected                map[string]int       `json:"rejected"`
	Pending                 map[string]int       `json:"pending"`
	InvalidReasons          []string             `json:"invalidReasons,omitempty"`
}

type ClosedEpochShard struct {
	ShardIndex              int                 `json:"shardIndex"`
	RequestedG0             time.Time           `json:"requestedG0"`
	RequestedG1             time.Time           `json:"requestedG1"`
	ActualG0                time.Time           `json:"actualG0"`
	ActualG1                time.Time           `json:"actualG1"`
	ActiveSeconds           float64             `json:"activeSeconds"`
	ClockUncertaintySeconds float64             `json:"clockUncertaintySeconds"`
	Finality                bool                `json:"finality"`
	C0                      MeasurementSnapshot `json:"c0"`
	C1                      MeasurementSnapshot `json:"c1"`
	Evidence                ArtifactReference   `json:"evidence"`
}

type ClosedEpochEvidence struct {
	SchemaVersion      string             `json:"schemaVersion"`
	RunID              string             `json:"runId"`
	DatasetSHA256      string             `json:"datasetSha256"`
	ShapeSHA256        string             `json:"shapeSha256"`
	SourceSHA          string             `json:"sourceSha"`
	TargetSHA          string             `json:"targetSha"`
	TargetImageDigest  string             `json:"targetImageDigest"`
	SamplerImageDigest string             `json:"samplerImageDigest"`
	TemplateSHA256     string             `json:"templateSha256"`
	Shards             []ClosedEpochShard `json:"shards"`
}

func validateSnapshot(snapshot MeasurementSnapshot) error {
	if snapshot.CapturedAt.IsZero() || !exactLowerHex(snapshot.SHA256, 32) {
		return errors.New("agentfleet: closed-epoch snapshot timestamp/digest is invalid")
	}
	agents := append([]MeasurementAgentCounters(nil), snapshot.Agents...)
	sort.Slice(agents, func(i, j int) bool { return agents[i].ClusterID < agents[j].ClusterID })
	raw, err := json.Marshal(agents)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != snapshot.SHA256 {
		return errors.New("agentfleet: closed-epoch snapshot digest does not match its counters")
	}
	seen := map[string]bool{}
	for _, agent := range agents {
		if agent.ClusterID == "" || seen[agent.ClusterID] {
			return errors.New("agentfleet: closed-epoch snapshot has duplicate or empty agents")
		}
		seen[agent.ClusterID] = true
		for family, value := range agent.Messages {
			if value < 0 {
				return errors.New("agentfleet: closed-epoch counter is negative")
			}
			if strings.HasSuffix(family, ":send_error") {
				return fmt.Errorf("agentfleet: error family %q cannot be successful load", family)
			}
			switch family {
			case "EVENT_TYPE_CAPABILITY_UPDATE", "EVENT_TYPE_STATUS_UPDATE", "EVENT_TYPE_REPORT_ADDONS", "EVENT_TYPE_COMMAND_ACK", "EVENT_TYPE_COMMAND_NACK":
			case "EVENT_TYPE_PING", "EVENT_TYPE_PONG":
			default:
				return fmt.Errorf("agentfleet: unmapped orchestration family %q", family)
			}
		}
		for _, value := range agent.Bytes {
			if value < 0 {
				return errors.New("agentfleet: closed-epoch byte counter is negative")
			}
		}
	}
	return nil
}

func LoadClosedEpochEvidence(path string) (*ClosedEpochEvidence, error) {
	if path == "" {
		return nil, errors.New("agentfleet: closed-epoch S1 evidence is required")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	var evidence ClosedEpochEvidence
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&evidence); err != nil {
		return nil, fmt.Errorf("agentfleet: decode closed-epoch evidence: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != nil && !errors.Is(err, io.EOF) {
		return nil, errors.New("agentfleet: closed-epoch evidence contains trailing JSON")
	}
	if evidence.SchemaVersion != ClosedEpochSchemaVersion || !validRunID(evidence.RunID) {
		return nil, errors.New("agentfleet: closed-epoch schema or run identity is invalid")
	}
	if !exactLowerHex(evidence.DatasetSHA256, 32) || !exactLowerHex(evidence.ShapeSHA256, 32) || !exactLowerHex(evidence.SourceSHA, 20) || !exactLowerHex(evidence.TargetSHA, 20) ||
		!exactLowerHex(evidence.TargetImageDigest, 32) || !exactLowerHex(evidence.SamplerImageDigest, 32) || !exactLowerHex(evidence.TemplateSHA256, 32) {
		return nil, errors.New("agentfleet: closed-epoch provenance digest is invalid")
	}
	if len(evidence.Shards) != 4 {
		return nil, errors.New("agentfleet: closed-epoch evidence requires all four shards")
	}
	seen := map[int]bool{}
	var requestedG0, requestedG1 time.Time
	for _, shard := range evidence.Shards {
		if shard.ShardIndex < 0 || shard.ShardIndex >= 4 || seen[shard.ShardIndex] {
			return nil, errors.New("agentfleet: closed-epoch shards are not disjoint")
		}
		seen[shard.ShardIndex] = true
		if shard.RequestedG0.IsZero() || shard.RequestedG1.Sub(shard.RequestedG0) != time.Hour {
			return nil, errors.New("agentfleet: closed-epoch requested G0/G1 must delimit one hour")
		}
		if requestedG0.IsZero() {
			requestedG0, requestedG1 = shard.RequestedG0, shard.RequestedG1
		} else if !shard.RequestedG0.Equal(requestedG0) || !shard.RequestedG1.Equal(requestedG1) {
			return nil, errors.New("agentfleet: closed-epoch shards must share requested G0/G1")
		}
		if !shard.Finality {
			return nil, errors.New("agentfleet: closed-epoch shard finality is false")
		}
		if shard.ActiveSeconds <= 0 || math.IsNaN(shard.ActiveSeconds) || math.IsInf(shard.ActiveSeconds, 0) || shard.ActualG1.Sub(shard.ActualG0).Seconds() != shard.ActiveSeconds {
			return nil, errors.New("agentfleet: closed-epoch activeSeconds does not equal G1-G0")
		}
		if shard.ClockUncertaintySeconds < 0 || math.IsNaN(shard.ClockUncertaintySeconds) || math.IsInf(shard.ClockUncertaintySeconds, 0) {
			return nil, errors.New("agentfleet: closed-epoch clock uncertainty is invalid")
		}
		if err := validateSnapshot(shard.C0); err != nil {
			return nil, fmt.Errorf("shard %d C0: %w", shard.ShardIndex, err)
		}
		if err := validateSnapshot(shard.C1); err != nil {
			return nil, fmt.Errorf("shard %d C1: %w", shard.ShardIndex, err)
		}
		if len(shard.C0.Agents) != 25 || len(shard.C1.Agents) != 25 {
			return nil, fmt.Errorf("agentfleet: shard %d does not contain 25 unique agents", shard.ShardIndex)
		}
		if err := validateArtifactReference(shard.Evidence); err != nil {
			return nil, fmt.Errorf("agentfleet: shard %d evidence reference: %w", shard.ShardIndex, err)
		}
	}
	return &evidence, nil
}

type FamilyRate struct {
	MessagesPerSecond float64 `json:"messagesPerSecond"`
	BytesPerSecond    float64 `json:"bytesPerSecond"`
}

func generationRate(shard ClosedEpochShard, family string) (FamilyRate, error) {
	var messages, bytes int64
	for i, before := range shard.C0.Agents {
		after := shard.C1.Agents[i]
		if before.ClusterID != after.ClusterID {
			return FamilyRate{}, errors.New("agentfleet: closed-epoch agent ordering changed")
		}
		messages += after.Messages[family] - before.Messages[family]
		bytes += after.Bytes[family] - before.Bytes[family]
	}
	if messages < 0 || bytes < 0 {
		return FamilyRate{}, fmt.Errorf("agentfleet: negative counter delta for %s", family)
	}
	return FamilyRate{
		MessagesPerSecond: float64(messages) / shard.ActiveSeconds,
		BytesPerSecond:    float64(bytes) / shard.ActiveSeconds,
	}, nil
}

func baselineRate(evidence *ClosedEpochEvidence, family string) (FamilyRate, error) {
	if evidence == nil {
		return FamilyRate{}, errors.New("agentfleet: closed-epoch evidence is required")
	}
	var total FamilyRate
	for _, shard := range evidence.Shards {
		rate, err := generationRate(shard, family)
		if err != nil {
			return FamilyRate{}, err
		}
		total.MessagesPerSecond += rate.MessagesPerSecond
		total.BytesPerSecond += rate.BytesPerSecond
	}
	if math.IsNaN(total.MessagesPerSecond) || math.IsNaN(total.BytesPerSecond) || math.IsInf(total.MessagesPerSecond, 0) || math.IsInf(total.BytesPerSecond, 0) {
		return FamilyRate{}, errors.New("agentfleet: invalid baseline rate")
	}
	return total, nil
}

func targetRate(evidence *ClosedEpochEvidence, family string) (FamilyRate, error) {
	rate, err := baselineRate(evidence, family)
	if err != nil {
		return FamilyRate{}, err
	}
	return FamilyRate{MessagesPerSecond: 2 * rate.MessagesPerSecond, BytesPerSecond: 2 * rate.BytesPerSecond}, nil
}

type PayloadStats struct {
	BytesP50       float64 `json:"bytesP50"`
	BytesP95       float64 `json:"bytesP95"`
	BytesMax       float64 `json:"bytesMax"`
	ItemsP50       float64 `json:"itemsP50"`
	ItemsP95       float64 `json:"itemsP95"`
	ItemsMax       float64 `json:"itemsMax"`
	SchemaBytesP50 float64 `json:"schemaBytesP50"`
	SchemaBytesP95 float64 `json:"schemaBytesP95"`
	SchemaBytesMax float64 `json:"schemaBytesMax"`
}

func payloadStats(shape CapturedShape, family string) (PayloadStats, error) {
	var bytesValues, itemValues, schemaValues []float64
	for _, sample := range shape.Samples {
		if sample.Type != family {
			continue
		}
		bytesValues = append(bytesValues, float64(sample.Bytes))
		itemValues = append(itemValues, float64(sample.Items))
		schemaValues = append(schemaValues, float64(sample.SchemaBytes))
	}
	if len(bytesValues) == 0 {
		return PayloadStats{}, fmt.Errorf("agentfleet: no payload samples for %s", family)
	}
	percentile := func(values []float64, q float64) float64 {
		sort.Float64s(values)
		index := int(math.Ceil(q*float64(len(values)))) - 1
		if index < 0 {
			index = 0
		}
		return values[index]
	}
	return PayloadStats{
		BytesP50: percentile(bytesValues, .5), BytesP95: percentile(bytesValues, .95), BytesMax: bytesValues[len(bytesValues)-1],
		ItemsP50: percentile(itemValues, .5), ItemsP95: percentile(itemValues, .95), ItemsMax: itemValues[len(itemValues)-1],
		SchemaBytesP50: percentile(schemaValues, .5), SchemaBytesP95: percentile(schemaValues, .95), SchemaBytesMax: schemaValues[len(schemaValues)-1],
	}, nil
}
