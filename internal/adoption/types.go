// Package adoption owns the internal audit-first product analytics read model.
package adoption

import (
	"fmt"
	"time"
)

const (
	RuleVersion = "adoption-rules-v1"

	FeatureDeployments   = "deployments"
	FeatureApprovals     = "approvals"
	FeatureFleetRollouts = "fleet_rollouts"

	ScopeOrganization = "organization"
	ScopeInstance     = "instance"

	FactUserActivity     = "user_activity"
	FactLogin            = "login"
	FactManagedOperation = "managed_operation"
)

type Window string

const (
	Window24h Window = "24h"
	Window7d  Window = "7d"
	Window30d Window = "30d"
)

// Fact is the canonical internal activity shape. ActorSubject is never serialized by APIs.
type Fact struct {
	Key               string
	OrgID             string
	ActorSubject      string
	Kind              string
	Feature           string
	ClusterID         string
	OccurredAt        time.Time
	Source            string
	SourceReference   string
	AttributionSource string
	RuleVersion       string
}

type RollingAggregate struct {
	Scope                   string
	OrgID                   string
	Window                  Window
	AsOf                    time.Time
	RuleVersion             string
	ActiveUsers             int64
	Logins                  int64
	ActiveOrganizations     int64
	ActivelyManagedClusters int64
	Complete                bool
	CoverageStart           *time.Time
}

type FeatureState struct {
	OrgID      string
	Feature    string
	Enabled    bool
	Configured bool
}

type FeatureAggregate struct {
	EligibleOrganizations   int64
	ConfiguredOrganizations int64
	UsingOrganizations      int64
	Complete                bool
	CoverageStart           *time.Time
}

type ClusterCurrentState struct {
	ObservedAt         time.Time
	Registered         int64
	CurrentlyConnected int64
	RecentlyActive     int64
}

type CountTrend struct {
	Status         string   `json:"status"`
	PreviousValue  *int64   `json:"previousValue,omitempty"`
	AbsoluteChange *int64   `json:"absoluteChange,omitempty"`
	PercentChange  *float64 `json:"percentChange,omitempty"`
	Reason         string   `json:"reason,omitempty"`
}

type RateTrend struct {
	Status                         string   `json:"status"`
	PreviousRate                   *float64 `json:"previousRate,omitempty"`
	AbsoluteChangePercentagePoints *float64 `json:"absoluteChangePercentagePoints,omitempty"`
	PercentChange                  *float64 `json:"percentChange,omitempty"`
	Reason                         string   `json:"reason,omitempty"`
}

func (w Window) Duration() (time.Duration, error) {
	switch w {
	case Window24h:
		return 24 * time.Hour, nil
	case Window7d:
		return 7 * 24 * time.Hour, nil
	case Window30d:
		return 30 * 24 * time.Hour, nil
	default:
		return 0, fmt.Errorf("adoption: unknown window %q", w)
	}
}

func WindowBounds(asOf time.Time, window Window) (time.Time, time.Time, error) {
	duration, err := window.Duration()
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	asOf = asOf.UTC()
	if asOf.IsZero() || !asOf.Truncate(5*time.Minute).Equal(asOf) {
		return time.Time{}, time.Time{}, fmt.Errorf("adoption: asOf must be an exact five-minute UTC boundary")
	}
	return asOf.Add(-duration), asOf, nil
}

func BucketStart(value time.Time) time.Time {
	return value.UTC().Truncate(5 * time.Minute)
}

func IsSmallCohort(activeUsers int64) bool { return activeUsers > 0 && activeUsers < 5 }

func CompareRateTrend(current float64, previous *float64) RateTrend {
	if previous == nil {
		return RateTrend{Status: "unknown", Reason: "insufficient_history"}
	}
	previousValue := *previous
	absolutePercentagePoints := (current - previousValue) * 100
	trend := RateTrend{Status: "ok", PreviousRate: &previousValue, AbsoluteChangePercentagePoints: &absolutePercentagePoints}
	if previousValue == 0 {
		trend.Reason = "zero_baseline"
		return trend
	}
	percent := (current - previousValue) / previousValue * 100
	trend.PercentChange = &percent
	return trend
}

func CompareCountTrend(current int64, previous *int64) CountTrend {
	if previous == nil {
		return CountTrend{Status: "unknown", Reason: "insufficient_history"}
	}
	previousValue := *previous
	absolute := current - previousValue
	trend := CountTrend{Status: "ok", PreviousValue: &previousValue, AbsoluteChange: &absolute}
	if previousValue == 0 {
		trend.Reason = "zero_baseline"
		return trend
	}
	percent := float64(absolute) / float64(previousValue) * 100
	trend.PercentChange = &percent
	return trend
}
