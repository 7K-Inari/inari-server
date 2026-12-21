package agentfleet

import (
	"fmt"
	"math"
	"sort"
)

// RouteMetrics is one low-cardinality API route class.
type RouteMetrics struct {
	P50MS       float64 `json:"p50Ms"`
	P95MS       float64 `json:"p95Ms"`
	P99MS       float64 `json:"p99Ms"`
	FailureRate float64 `json:"failureRate"`
}

// ScenarioMetrics contains all gate inputs; zero values are not assumed healthy.
type ScenarioMetrics struct {
	UnexpectedDrops              int
	PlannedRotations             int
	RotationReconnectMS          []float64
	DuplicateEffects             int
	TerminalAgentErrors          int
	DuplicateCommandsRedelivered int
	SubsequentTerminalACKs       int
	RedeliveredCommands          []RedeliveredCommand
	LostCommands                 int
	UnexpectedRestarts           int
	RestartEvidenceComplete      bool
	OOMKilledRestarts            int
	PanicRestarts                int
	SendQueueOverflows           int
	APIRead                      map[string]RouteMetrics
	AckMS                        []float64
	ResyncMS                     []float64
	StreamStartMS                []float64
	TokenLatencyMS               []float64
	FreshTokens                  int
	TokenAttempts                int
	TokenFailures                int
	OpenFGACheckP99MS            float64
	OpenFGAListP99MS             float64
}

type Violation struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

func Percentile(values []float64, quantile float64) (float64, error) {
	if len(values) == 0 {
		return 0, fmt.Errorf("agentfleet: percentile of empty sample")
	}
	if quantile <= 0 || quantile > 1 {
		return 0, fmt.Errorf("agentfleet: invalid quantile %v", quantile)
	}
	ordered := append([]float64(nil), values...)
	sort.Float64s(ordered)
	rank := int(math.Ceil(quantile * float64(len(ordered))))
	if rank < 1 {
		rank = 1
	}
	return ordered[rank-1], nil
}

func EvaluateScenario(s Scenario, m ScenarioMetrics) []Violation {
	var violations []Violation
	add := func(field, message string) {
		violations = append(violations, Violation{Field: field, Message: message})
	}
	if m.UnexpectedDrops != 0 {
		add("unexpectedDrops", fmt.Sprintf("%d unexpected stream drops", m.UnexpectedDrops))
	}
	if m.DuplicateEffects != 0 {
		add("duplicateEffects", fmt.Sprintf("%d visible duplicate effects", m.DuplicateEffects))
	}
	if m.TerminalAgentErrors != 0 {
		add("terminalAgentErrors", fmt.Sprintf("%d agents have fatal Run errors", m.TerminalAgentErrors))
	}
	if m.LostCommands != 0 {
		add("lostCommands", fmt.Sprintf("%d redelivered commands did not reach a fresh terminal ACK", m.LostCommands))
	}
	if m.UnexpectedRestarts != 0 {
		add("unexpectedRestarts", fmt.Sprintf("%d unexpected restarts", m.UnexpectedRestarts))
	}
	if m.OOMKilledRestarts != 0 {
		add("oomKilledRestarts", fmt.Sprintf("%d OOM-killed containers", m.OOMKilledRestarts))
	}
	if m.PanicRestarts != 0 {
		add("panicRestarts", fmt.Sprintf("%d panic/fatal runtime restarts", m.PanicRestarts))
	}
	if m.SendQueueOverflows != 0 {
		add("sendQueueOverflows", fmt.Sprintf("%d non-pong send queue overflows", m.SendQueueOverflows))
	}
	if s.APIReadP95MS > 0 {
		if len(m.APIRead) == 0 {
			add("apiRead", "missing API route metrics")
		}
		for route, metrics := range m.APIRead {
			if metrics.P50MS <= 0 || metrics.P95MS <= 0 || metrics.P99MS <= 0 ||
				math.IsNaN(metrics.P50MS) || math.IsNaN(metrics.P95MS) || math.IsNaN(metrics.P99MS) ||
				math.IsInf(metrics.P50MS, 0) || math.IsInf(metrics.P95MS, 0) || math.IsInf(metrics.P99MS, 0) {
				add("apiRead."+route, "missing or invalid latency samples")
				continue
			}
			if metrics.FailureRate < 0 || metrics.FailureRate > 1 || math.IsNaN(metrics.FailureRate) {
				add("apiRead."+route+".failureRate", "invalid failure rate")
				continue
			}
			if metrics.P95MS > float64(s.APIReadP95MS) {
				add("apiRead."+route+".p95", fmt.Sprintf("%.3fms exceeds %dms", metrics.P95MS, s.APIReadP95MS))
			}
			if metrics.P99MS > float64(s.APIReadP99MS) {
				add("apiRead."+route+".p99", fmt.Sprintf("%.3fms exceeds %dms", metrics.P99MS, s.APIReadP99MS))
			}
			if metrics.FailureRate > 0.01 {
				add("apiRead."+route+".failureRate", fmt.Sprintf("%.4f exceeds 0.01", metrics.FailureRate))
			}
		}
	}
	if s.ID == "S1" {
		if !m.RestartEvidenceComplete {
			add("restartEvidence", "observed restart/OOM/panic evidence is missing")
		}
		if m.PlannedRotations == 0 || len(m.RotationReconnectMS) != m.PlannedRotations {
			add("plannedRotations", "planned rotation samples are missing or incomplete")
		}
		for _, elapsed := range m.RotationReconnectMS {
			if elapsed > float64(s.RotationReconnectSeconds*1000) {
				add("rotationReconnect", fmt.Sprintf("%.3fms exceeds %ds", elapsed, s.RotationReconnectSeconds))
			}
		}
	}
	if s.ID == "S3" {
		expected := s.ChurnAgents * s.ChurnCycles
		freshEvidence := 0
		for _, command := range m.RedeliveredCommands {
			if command.TerminalACKAt.After(command.RedeliveredAt) {
				freshEvidence++
			}
		}
		if m.DuplicateCommandsRedelivered != expected || m.SubsequentTerminalACKs != expected || len(m.RedeliveredCommands) != expected || freshEvidence != expected {
			add("duplicateCommands", fmt.Sprintf("redelivered/terminal ACKs/fresh evidence = %d/%d/%d, want %d", m.DuplicateCommandsRedelivered, m.SubsequentTerminalACKs, freshEvidence, expected))
		}
	}
	if s.ID == "S2" || s.ID == "S3" || s.ID == "S4" {
		expected := s.ActiveSyncs
		if s.ID == "S3" {
			expected = s.ChurnAgents * s.ChurnCycles
		}
		if len(m.ResyncMS) != expected {
			add("resync.count", fmt.Sprintf("got %d resyncs, want %d", len(m.ResyncMS), expected))
		}
		for _, elapsed := range m.ResyncMS {
			limit := s.SyncTimeoutSeconds
			if s.ID == "S4" {
				limit = s.FleetResyncSeconds
			}
			if elapsed > float64(limit*1000) {
				add("resync.duration", fmt.Sprintf("%.3fms exceeds %ds", elapsed, limit))
			}
		}
	}
	if s.ID == "S2" {
		if len(m.AckMS) < s.ActiveSyncs {
			add("ack.count", fmt.Sprintf("got %d ACKs, want at least %d", len(m.AckMS), s.ActiveSyncs))
		} else {
			p95, err95 := Percentile(m.AckMS, 0.95)
			p99, err99 := Percentile(m.AckMS, 0.99)
			if err95 != nil || p95 > float64(s.AckP95MS) {
				add("ack.p95", fmt.Sprintf("%.3fms exceeds %dms", p95, s.AckP95MS))
			}
			if err99 != nil || p99 > float64(s.AckP99MS) {
				add("ack.p99", fmt.Sprintf("%.3fms exceeds %dms", p99, s.AckP99MS))
			}
		}
	}
	if s.ID == "S4" {
		if len(m.StreamStartMS) != s.Agents {
			add("streamStart.count", fmt.Sprintf("got %d streams, want %d", len(m.StreamStartMS), s.Agents))
		}
		for _, elapsed := range m.StreamStartMS {
			if elapsed > float64(s.StreamStartSeconds*1000) {
				add("streamStart.duration", fmt.Sprintf("%.3fms exceeds %ds", elapsed, s.StreamStartSeconds))
			}
		}
	}
	if s.TokenP95MS > 0 {
		if m.TokenAttempts == 0 || len(m.TokenLatencyMS) == 0 {
			add("token.samples", "missing fresh-token measurements")
		} else {
			p95, err := Percentile(m.TokenLatencyMS, 0.95)
			if err != nil || p95 > float64(s.TokenP95MS) {
				add("token.p95", fmt.Sprintf("%.3fms exceeds %dms", p95, s.TokenP95MS))
			}
			if float64(m.TokenFailures)/float64(m.TokenAttempts) >= s.TokenFailureRate {
				add("token.failureRate", fmt.Sprintf("%d/%d failures exceeds %.2f", m.TokenFailures, m.TokenAttempts, s.TokenFailureRate))
			}
		}
	}
	if s.ID == "S5" {
		if m.OpenFGACheckP99MS <= 0 || m.OpenFGAListP99MS <= 0 {
			add("openfga.p99", "native Check/ListObjects p99 measurements are required")
		}
	}
	return violations
}
