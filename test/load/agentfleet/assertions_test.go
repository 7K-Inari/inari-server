package agentfleet

import (
	"testing"
	"time"
)

func healthyMetrics(id string) ScenarioMetrics {
	m := ScenarioMetrics{
		PlannedRotations: 2, RotationReconnectMS: []float64{100, 200},
		APIRead:        map[string]RouteMetrics{"me-permissions": {P50MS: 20, P95MS: 500, P99MS: 2000, FailureRate: 0.001}},
		TokenLatencyMS: []float64{10, 20}, TokenAttempts: 2,
		OpenFGACheckP99MS: 10, OpenFGAListP99MS: 20, RestartEvidenceComplete: true,
	}
	switch id {
	case "S2":
		m.ResyncMS = make([]float64, 50)
		m.AckMS = make([]float64, 50)
		for i := range m.AckMS {
			m.AckMS[i] = 100
		}
	case "S3":
		m.ResyncMS = make([]float64, 30)
		m.DuplicateCommandsRedelivered = 30
		m.SubsequentTerminalACKs = 30
		for i := 0; i < 30; i++ {
			redeliveredAt := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
			m.RedeliveredCommands = append(m.RedeliveredCommands, RedeliveredCommand{RedeliveredAt: redeliveredAt, TerminalACKAt: redeliveredAt.Add(time.Millisecond)})
		}
	case "S4":
		m.StreamStartMS = make([]float64, 100)
		m.ResyncMS = make([]float64, 100)
	}
	return m
}

func TestEvaluateScenarioBoundariesAndMissingData(t *testing.T) {
	for _, scenario := range ApprovedScenarios() {
		if violations := EvaluateScenario(scenario, healthyMetrics(scenario.ID)); len(violations) != 0 {
			t.Fatalf("%s boundary metrics rejected: %+v", scenario.ID, violations)
		}
	}

	s1 := ApprovedScenarios()[0]
	missingAPI := healthyMetrics("S1")
	missingAPI.APIRead = nil
	if violations := EvaluateScenario(s1, missingAPI); len(violations) == 0 {
		t.Fatal("missing API data passed S1")
	}
	missingP99 := healthyMetrics("S1")
	route := missingP99.APIRead["me-permissions"]
	route.P99MS = 0
	missingP99.APIRead["me-permissions"] = route
	if violations := EvaluateScenario(s1, missingP99); len(violations) == 0 {
		t.Fatal("missing p99 sample passed S1")
	}
	missingRestarts := healthyMetrics("S1")
	missingRestarts.RestartEvidenceComplete = false
	if violations := EvaluateScenario(s1, missingRestarts); len(violations) == 0 {
		t.Fatal("missing restart/OOM/panic evidence passed S1")
	}
	noRotations := healthyMetrics("S1")
	noRotations.PlannedRotations = 0
	noRotations.RotationReconnectMS = nil
	if violations := EvaluateScenario(s1, noRotations); len(violations) == 0 {
		t.Fatal("untested planned rotations passed S1")
	}
}

func TestEvaluateScenarioPreservesFailures(t *testing.T) {
	s2 := ApprovedScenarios()[1]
	m := healthyMetrics("S2")
	m.ResyncMS[0] = 120001
	m.AckMS = append(m.AckMS, 5001)
	m.DuplicateEffects = 1
	m.SendQueueOverflows = 1
	if violations := EvaluateScenario(s2, m); len(violations) < 4 {
		t.Fatalf("S2 failures were hidden: %+v", violations)
	}

	s4 := ApprovedScenarios()[3]
	cold := healthyMetrics("S4")
	cold.StreamStartMS[0] = 120001
	cold.TokenFailures = 1
	cold.TokenAttempts = 1 // 100% > the fixed 2% gate
	if violations := EvaluateScenario(s4, cold); len(violations) < 2 {
		t.Fatalf("S4 failures were hidden: %+v", violations)
	}
	cold = healthyMetrics("S4")
	cold.TokenAttempts = 50
	cold.TokenFailures = 1
	if violations := EvaluateScenario(s4, cold); len(violations) == 0 {
		t.Fatal("exactly 2% token failures passed the strictly-less-than gate")
	}

	if _, err := Percentile(nil, 0.95); err == nil {
		t.Fatal("empty percentile passed")
	}
}
