package agentfleet

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

func validEventRecoveryInput() EventRecoveryInput {
	start := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	input := EventRecoveryInput{
		RunID:         "e2e-recovery-load",
		TargetEventID: 1,
		BacklogEventIDs: func() []int64 {
			ids := make([]int64, EventRecoveryBacklogCount)
			for i := range ids {
				ids[i] = int64(i + 2)
			}
			return ids
		}(),
		FinalVictimLeaseExpiresAt: start.Add(45 * time.Second),
		FinalVictimExpirySequence: 2,
		VictimLostAt:              start.Add(20 * time.Second),
		DrainCompletedAt:          start.Add(60 * time.Second),
		SteadyOldestLagSeconds:    []float64{1, 2, 3, 4, 5},
		ClaimExpiredRunDelta:      1,
		Transitions: []ClaimTransition{
			{Sequence: 1, LSN: "0/1", XID: "100", EventID: 1, Kind: "claim", Status: "claimed", Attempts: 1, ClaimToken: "victim-token", LeasedBy: "victim-owner", LeasedAt: start, LeaseExpiresAt: start.Add(30 * time.Second), UpdatedAt: start},
			{Sequence: 2, LSN: "0/2", XID: "100", EventID: 1, Kind: "renew", Status: "claimed", Attempts: 1, ClaimToken: "victim-token", LeasedBy: "victim-owner", LeaseExpiresAt: start.Add(45 * time.Second), UpdatedAt: start.Add(10 * time.Second)},
			{Sequence: 3, LSN: "0/3", XID: "101", EventID: 1, Kind: "claim", Status: "claimed", Attempts: 2, ClaimToken: "survivor-token", LeasedBy: "survivor-owner", LeasedAt: start.Add(46 * time.Second), LeaseExpiresAt: start.Add(76 * time.Second), UpdatedAt: start.Add(46 * time.Second)},
			{Sequence: 4, LSN: "0/4", XID: "102", EventID: 1, Kind: "complete", Status: "delivered", Attempts: 2, CompletedAt: start.Add(47 * time.Second), UpdatedAt: start.Add(47 * time.Second)},
		},
	}
	input.Events = append(input.Events, RecoveryEventEvidence{EventID: 1, Outcome: "delivered", Attempts: 2, VisibleEffects: 1})
	for _, id := range input.BacklogEventIDs {
		input.Events = append(input.Events, RecoveryEventEvidence{EventID: id, Outcome: "delivered", Attempts: 1, VisibleEffects: 1})
	}
	return input
}

func TestEvaluateEventRecoveryValidEvidencePasses(t *testing.T) {
	report := EvaluateEventRecovery(validEventRecoveryInput())
	if report.Status != "PASS" || len(report.Violations) != 0 {
		t.Fatalf("valid recovery report = %+v", report)
	}
	if report.ExpectedEvents != 65 || report.DeliveredEvents != 65 || report.CrashTargetAttempts != 2 || report.NaturalExpiryRedeliveries != 1 {
		t.Fatalf("recovery counts = %+v", report)
	}
	if !report.DistinctVictimSurvivorClaims || report.SteadyOldestLagP95Seconds != 5 || report.DrainSeconds != 40 {
		t.Fatalf("recovery timing/claim evidence = %+v", report)
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"victim-token", "survivor-token", "victim-owner", "survivor-owner", "eventId", "claimToken"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("public report leaked %q: %s", forbidden, raw)
		}
	}
}

func TestEventRecoveryFreshnessEvidenceDoesNotChangeVerdict(t *testing.T) {
	input := validEventRecoveryInput()
	input.OutboxFreshnessStatus = "NOT_RUN"
	report := EvaluateEventRecovery(input)
	if report.Status != "PASS" || report.OutboxFreshnessStatus != "NOT_RUN" || len(report.OutboxLastSuccessStaleness) != 0 {
		t.Fatalf("NOT_RUN freshness changed recovery evidence: %+v", report)
	}
	input.OutboxFreshnessStatus = "EXECUTED"
	input.OutboxLastSuccessStaleness = []ServiceMetricSample{{Labels: map[string]string{"handler": "notifications"}, Value: 2.5}}
	report = EvaluateEventRecovery(input)
	if report.Status != "PASS" || report.OutboxFreshnessStatus != "EXECUTED" || len(report.OutboxLastSuccessStaleness) != 1 || report.OutboxLastSuccessStaleness[0].Value != 2.5 {
		t.Fatalf("EXECUTED freshness changed recovery evidence: %+v", report)
	}
}

func TestEvaluateEventRecoveryNegativeControls(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*EventRecoveryInput)
		wantErr string
	}{
		{"dead letter cannot satisfy drain", func(in *EventRecoveryInput) { in.Events[2].Outcome = "dead_letter" }, "outcome"},
		{"missing event", func(in *EventRecoveryInput) { in.Events = in.Events[:64] }, "65"},
		{"third target attempt", func(in *EventRecoveryInput) { in.Events[0].Attempts = 3 }, "attempts"},
		{"duplicate visible effect", func(in *EventRecoveryInput) { in.Events[0].VisibleEffects = 2 }, "visible"},
		{"duplicate backlog identity", func(in *EventRecoveryInput) { in.BacklogEventIDs[0] = in.BacklogEventIDs[1] }, "unique"},
		{"missing lag samples", func(in *EventRecoveryInput) { in.SteadyOldestLagSeconds = nil }, "lag"},
		{"p95 above ten seconds", func(in *EventRecoveryInput) { in.SteadyOldestLagSeconds = []float64{11, 11} }, "p95"},
		{"max above thirty seconds", func(in *EventRecoveryInput) { in.SteadyOldestLagSeconds = []float64{1, 31} }, "max"},
		{"nan lag", func(in *EventRecoveryInput) { in.SteadyOldestLagSeconds = []float64{math.NaN()} }, "finite"},
		{"drain above five minutes", func(in *EventRecoveryInput) { in.DrainCompletedAt = in.VictimLostAt.Add(301 * time.Second) }, "300"},
		{"same claim token", func(in *EventRecoveryInput) { in.Transitions[2].ClaimToken = "victim-token" }, "distinct"},
		{"same claim owner", func(in *EventRecoveryInput) { in.Transitions[2].LeasedBy = "victim-owner" }, "distinct"},
		{"survivor before final expiry", func(in *EventRecoveryInput) {
			in.Transitions[2].LeasedAt = in.FinalVictimLeaseExpiresAt.Add(-time.Second)
		}, "expiry"},
		{"completion before final expiry", func(in *EventRecoveryInput) {
			in.Transitions[3].CompletedAt = in.FinalVictimLeaseExpiresAt.Add(-time.Second)
		}, "expiry"},
		{"missing survivor completion", func(in *EventRecoveryInput) { in.Transitions = in.Transitions[:3] }, "complete"},
		{"missing final expiry", func(in *EventRecoveryInput) { in.FinalVictimLeaseExpiresAt = time.Time{} }, "final"},
		{"unattributed claim expiry", func(in *EventRecoveryInput) { in.ClaimExpiredRunDelta = 0 }, "claim_expired"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			input := validEventRecoveryInput()
			tc.mutate(&input)
			report := EvaluateEventRecovery(input)
			if report.Status != "FAIL" || len(report.Violations) == 0 {
				t.Fatalf("negative control passed: %+v", report)
			}
			joined := ""
			for _, violation := range report.Violations {
				joined += violation.Field + " " + violation.Message + "\n"
			}
			if !strings.Contains(joined, tc.wantErr) {
				t.Fatalf("violations %q do not contain %q", joined, tc.wantErr)
			}
		})
	}
}

func TestEvaluateEventRecoveryRejectsRenewalAfterFinalExpiryCapture(t *testing.T) {
	input := validEventRecoveryInput()
	input.Transitions = append(input.Transitions[:2], append([]ClaimTransition{{Sequence: 3, EventID: 1, Kind: "renew", Status: "claimed", Attempts: 1, ClaimToken: "victim-token", LeasedBy: "victim-owner", LeaseExpiresAt: input.FinalVictimLeaseExpiresAt.Add(time.Second)}}, input.Transitions[2:]...)...)
	for i := 3; i < len(input.Transitions); i++ {
		input.Transitions[i].Sequence++
	}
	report := EvaluateEventRecovery(input)
	if report.Status != "FAIL" || !strings.Contains(report.Violations[0].Field, "renew") {
		t.Fatalf("post-capture renewal report = %+v", report)
	}
}
