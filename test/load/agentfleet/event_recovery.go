package agentfleet

import (
	"fmt"
	"math"
	"time"
)

const (
	EventRecoverySchema          = "inari.event-recovery/v1"
	EventRecoveryHandler         = "authz-tuple-writer"
	EventRecoveryBacklogCount    = 64
	EventRecoveryMaxLagP95Secs   = 10
	EventRecoveryMaxLagSecs      = 30
	EventRecoveryMaxDrainSeconds = 300
	EventRecoveryHelperModeEnv   = "INARI_TEST_EVENT_RECOVERY_HELPER"
	EventRecoveryTargetEnv       = "INARI_TEST_EVENT_RECOVERY_TARGET"
	EventRecoveryMarkerEnv       = "INARI_TEST_EVENT_RECOVERY_MARKER"
	EventRecoveryHelperMode      = "event-recovery-before-outcome-v1"
)

// ClaimTransition is one committed outbox_deliveries change observed through
// the isolated run-owned change-capture stream. Sequence is capture order; LSN
// and XID retain the PostgreSQL provenance without relying on mutable row state.
type ClaimTransition struct {
	Sequence       uint64
	LSN            string
	XID            string
	EventID        int64
	Kind           string
	Status         string
	Attempts       int
	ClaimToken     string
	LeasedBy       string
	LeasedAt       time.Time
	LeaseExpiresAt time.Time
	CompletedAt    time.Time
	UpdatedAt      time.Time
}

// RecoveryEventEvidence reconciles one exact event and its visible effect.
type RecoveryEventEvidence struct {
	EventID        int64
	Outcome        string
	Attempts       int
	VisibleEffects int
}

// EventRecoveryInput contains raw, access-controlled evidence. Public reports
// intentionally omit event IDs, claim tokens and owner identifiers.
type EventRecoveryInput struct {
	RunID                      string
	TargetEventID              int64
	BacklogEventIDs            []int64
	Events                     []RecoveryEventEvidence
	Transitions                []ClaimTransition
	FinalVictimLeaseExpiresAt  time.Time
	FinalVictimExpirySequence  uint64
	VictimLostAt               time.Time
	DrainCompletedAt           time.Time
	SteadyOldestLagSeconds     []float64
	ClaimExpiredRunDelta       int
	OutboxFreshnessStatus      string
	OutboxLastSuccessStaleness []ServiceMetricSample
}

// EventRecoveryReport is the sanitized inari.event-recovery/v1 result.
type EventRecoveryReport struct {
	Schema                       string                `json:"schema"`
	RunID                        string                `json:"runId"`
	Status                       string                `json:"status"`
	ExpectedEvents               int                   `json:"expectedEvents"`
	DeliveredEvents              int                   `json:"deliveredEvents"`
	DeadLetteredEvents           int                   `json:"deadLetteredEvents"`
	MissingEvents                int                   `json:"missingEvents"`
	UnresolvedEvents             int                   `json:"unresolvedEvents"`
	CrashTargetAttempts          int                   `json:"crashTargetAttempts"`
	NaturalExpiryRedeliveries    int                   `json:"naturalExpiryRedeliveries"`
	DistinctVictimSurvivorClaims bool                  `json:"distinctVictimSurvivorClaims"`
	ClaimExpiredRunDelta         int                   `json:"claimExpiredRunDelta"`
	SteadyOldestLagP95Seconds    float64               `json:"steadyOldestLagP95Seconds"`
	SteadyOldestLagMaxSeconds    float64               `json:"steadyOldestLagMaxSeconds"`
	DrainSeconds                 float64               `json:"drainSeconds"`
	OutboxFreshnessStatus        string                `json:"outboxFreshnessStatus,omitempty"`
	OutboxLastSuccessStaleness   []ServiceMetricSample `json:"outboxLastSuccessStaleness,omitempty"`
	Violations                   []Violation           `json:"violations,omitempty"`
}

// EvaluateEventRecovery applies the fixed all-delivered recovery gate. It never
// treats terminal/dead-letter state, a zero backlog or missing samples as proof.
func EvaluateEventRecovery(input EventRecoveryInput) EventRecoveryReport {
	report := EventRecoveryReport{
		Schema:                     EventRecoverySchema,
		RunID:                      input.RunID,
		Status:                     "FAIL",
		ExpectedEvents:             EventRecoveryBacklogCount + 1,
		ClaimExpiredRunDelta:       input.ClaimExpiredRunDelta,
		OutboxFreshnessStatus:      input.OutboxFreshnessStatus,
		OutboxLastSuccessStaleness: append([]ServiceMetricSample(nil), input.OutboxLastSuccessStaleness...),
	}
	add := func(field, message string) {
		report.Violations = append(report.Violations, Violation{Field: field, Message: message})
	}
	if !validRunID(input.RunID) {
		add("runId", "run-scoped recovery run ID is required")
	}
	if input.TargetEventID <= 0 {
		add("target", "positive crash-target identity is required")
	}
	expected := map[int64]bool{input.TargetEventID: true}
	for _, id := range input.BacklogEventIDs {
		if id <= 0 || expected[id] {
			add("backlog.unique", "backlog identities must be positive, unique and distinct from the target")
			continue
		}
		expected[id] = true
	}
	if len(input.BacklogEventIDs) != EventRecoveryBacklogCount || len(expected) != EventRecoveryBacklogCount+1 {
		add("backlog.count", fmt.Sprintf("backlog plus target identities = %d, want 65", len(expected)))
	}

	events := make(map[int64]RecoveryEventEvidence, len(input.Events))
	for _, event := range input.Events {
		if events[event.EventID].EventID != 0 {
			add("events.unique", "an event identity has duplicate outcome evidence")
			continue
		}
		events[event.EventID] = event
	}
	for id := range expected {
		event, found := events[id]
		if !found {
			report.MissingEvents++
			report.UnresolvedEvents++
			continue
		}
		switch event.Outcome {
		case "delivered":
			report.DeliveredEvents++
		case "dead_letter":
			report.DeadLetteredEvents++
		default:
			report.UnresolvedEvents++
		}
		if event.Outcome != "delivered" {
			add("events.outcome", "every crash-target/backlog event must be DELIVERED; dead-letter, terminal or unresolved state is insufficient")
		}
		if event.VisibleEffects != 1 {
			add("events.visible_effect", "every event must reconcile to exactly one visible effect")
		}
	}
	if len(input.Events) != EventRecoveryBacklogCount+1 || report.MissingEvents != 0 || len(events) != len(expected) {
		add("events.count", fmt.Sprintf("reconciled event evidence = %d, want all 65", len(events)))
	}
	if target, found := events[input.TargetEventID]; found {
		report.CrashTargetAttempts = target.Attempts
		if target.Attempts != 2 {
			add("target.attempts", "crash target must have exactly two attempts, never a third live attempt")
		}
	} else {
		add("target.attempts", "crash-target attempts are missing")
	}
	if input.ClaimExpiredRunDelta != 1 {
		add("claim_expired.attribution", "claim_expired must have an isolated run-local delta of exactly one for the target")
	}

	if len(input.SteadyOldestLagSeconds) == 0 {
		add("lag.samples", "steady oldest-undelivered-age lag samples are required")
	}
	validLag := len(input.SteadyOldestLagSeconds) > 0
	for _, sample := range input.SteadyOldestLagSeconds {
		if sample < 0 || math.IsNaN(sample) || math.IsInf(sample, 0) {
			add("lag.finite", "lag samples must be finite and nonnegative")
			validLag = false
			continue
		}
		report.SteadyOldestLagMaxSeconds = math.Max(report.SteadyOldestLagMaxSeconds, sample)
	}
	if validLag {
		p95, err := Percentile(input.SteadyOldestLagSeconds, 0.95)
		if err != nil {
			add("lag.samples", err.Error())
		} else {
			report.SteadyOldestLagP95Seconds = p95
		}
		if p95 > EventRecoveryMaxLagP95Secs {
			add("lag.p95", fmt.Sprintf("steady oldest-event lag p95 %.3fs exceeds 10s", p95))
		}
		if report.SteadyOldestLagMaxSeconds > EventRecoveryMaxLagSecs {
			add("lag.max", fmt.Sprintf("steady oldest-event lag max %.3fs exceeds 30s", report.SteadyOldestLagMaxSeconds))
		}
	}
	if input.VictimLostAt.IsZero() || input.DrainCompletedAt.IsZero() || !input.DrainCompletedAt.After(input.VictimLostAt) {
		add("drain.timestamps", "victim-loss and all-delivered observation timestamps are required")
	} else {
		report.DrainSeconds = input.DrainCompletedAt.Sub(input.VictimLostAt).Seconds()
		if report.DrainSeconds > EventRecoveryMaxDrainSeconds {
			add("drain.300s", fmt.Sprintf("all-65-DELIVERED drain %.3fs exceeds 300s", report.DrainSeconds))
		}
	}

	validateRecoveryClaims(input, &report)
	if len(report.Violations) == 0 {
		report.Status = "PASS"
	}
	return report
}

func validateRecoveryClaims(input EventRecoveryInput, report *EventRecoveryReport) {
	add := func(field, message string) {
		report.Violations = append(report.Violations, Violation{Field: field, Message: message})
	}
	if input.FinalVictimLeaseExpiresAt.IsZero() || input.FinalVictimExpirySequence == 0 {
		add("expiry.final", "final persisted victim expiry and its capture sequence are required")
		return
	}
	var target []ClaimTransition
	for _, transition := range input.Transitions {
		if transition.EventID == input.TargetEventID {
			target = append(target, transition)
		}
	}
	if len(target) < 3 {
		add("claims.complete", "victim claim, survivor claim and survivor complete transitions are required")
		return
	}
	var lastSequence uint64
	for _, transition := range target {
		if transition.Sequence == 0 || transition.Sequence <= lastSequence {
			add("claims.sequence", "committed claim transitions must have strictly increasing capture sequence")
			return
		}
		lastSequence = transition.Sequence
	}
	victimClaim := target[0]
	if victimClaim.Kind != "claim" || victimClaim.Status != "claimed" || victimClaim.Attempts != 1 || victimClaim.ClaimToken == "" || victimClaim.LeasedBy == "" || victimClaim.LeasedAt.IsZero() || victimClaim.LeaseExpiresAt.IsZero() {
		add("claims.victim", "first transition must be a complete victim claim at attempt one")
		return
	}
	var survivorClaim *ClaimTransition
	var survivorComplete *ClaimTransition
	lastVictimExpiry := victimClaim.LeaseExpiresAt
	for i := 1; i < len(target); i++ {
		transition := &target[i]
		switch transition.Kind {
		case "renew":
			if survivorClaim != nil || transition.Sequence > input.FinalVictimExpirySequence {
				add("renew.after_final_capture", "victim renewal after final-expiry capture or survivor claim is invalid")
				continue
			}
			if transition.ClaimToken != victimClaim.ClaimToken || transition.LeasedBy != victimClaim.LeasedBy || transition.Attempts != 1 || !transition.LeaseExpiresAt.After(lastVictimExpiry) {
				add("renew.victim", "renewals must belong to the victim claim and extend its expiry")
				continue
			}
			lastVictimExpiry = transition.LeaseExpiresAt
		case "claim":
			if survivorClaim != nil || transition.Attempts != 2 || transition.Status != "claimed" || transition.ClaimToken == "" || transition.LeasedBy == "" || transition.LeasedAt.IsZero() {
				add("claims.survivor", "exactly one survivor claim at attempt two is required")
				continue
			}
			candidate := *transition
			survivorClaim = &candidate
		case "complete":
			if survivorClaim == nil || survivorComplete != nil || transition.Status != "delivered" || transition.CompletedAt.IsZero() {
				add("claims.complete", "one survivor DELIVERED completion must follow the survivor claim")
				continue
			}
			candidate := *transition
			survivorComplete = &candidate
		default:
			add("claims.kind", "unknown committed claim transition")
		}
	}
	if !lastVictimExpiry.Equal(input.FinalVictimLeaseExpiresAt) {
		add("expiry.final", "final persisted victim expiry must equal the last captured victim claim/renewal")
	}
	var finalTransition *ClaimTransition
	for i := range target {
		if target[i].Sequence == input.FinalVictimExpirySequence {
			finalTransition = &target[i]
			break
		}
	}
	if finalTransition == nil || finalTransition.ClaimToken != victimClaim.ClaimToken || !finalTransition.LeaseExpiresAt.Equal(input.FinalVictimLeaseExpiresAt) {
		add("expiry.sequence", "final-expiry capture sequence must identify the last persisted victim claim/renewal")
	}
	if survivorClaim == nil || survivorComplete == nil {
		add("claims.complete", "survivor claim and DELIVERED completion evidence are required")
		return
	}
	report.NaturalExpiryRedeliveries = 1
	report.DistinctVictimSurvivorClaims = survivorClaim.ClaimToken != victimClaim.ClaimToken && survivorClaim.LeasedBy != victimClaim.LeasedBy
	if !report.DistinctVictimSurvivorClaims {
		add("claims.distinct", "victim and survivor claim token and owner must be distinct")
	}
	if survivorClaim.LeasedAt.Before(input.FinalVictimLeaseExpiresAt) || survivorComplete.CompletedAt.Before(input.FinalVictimLeaseExpiresAt) || survivorComplete.CompletedAt.Before(survivorClaim.LeasedAt) {
		add("expiry.order", "survivor leased_at and completed_at must be at/after final persisted victim expiry, with completion at/after claim")
	}
}
