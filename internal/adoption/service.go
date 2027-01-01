package adoption

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/planlimits"
)

var ErrAggregateUnavailable = errors.New("adoption: aggregate unavailable")

type ViewMeta struct {
	Window                Window     `json:"window"`
	Start                 time.Time  `json:"start"`
	End                   time.Time  `json:"end"`
	AsOf                  time.Time  `json:"asOf"`
	LastSuccessfulRefresh *time.Time `json:"lastSuccessfulRefresh,omitempty"`
	SourceWatermark       *time.Time `json:"sourceWatermark,omitempty"`
	CoverageStart         *time.Time `json:"coverageStart,omitempty"`
	RefreshStatus         string     `json:"refreshStatus"`
	StaleReason           string     `json:"staleReason,omitempty"`
	RuleVersion           string     `json:"ruleVersion"`
}

type CountMetric struct {
	Status      string     `json:"status"`
	Value       *int64     `json:"value,omitempty"`
	SmallCohort bool       `json:"smallCohort"`
	Trend       CountTrend `json:"trend"`
	Reason      string     `json:"reason,omitempty"`
}

type RateMetric struct {
	Status      string    `json:"status"`
	Numerator   int64     `json:"numerator"`
	Denominator int64     `json:"denominator"`
	Rate        *float64  `json:"rate,omitempty"`
	Percentage  *float64  `json:"percentage,omitempty"`
	Trend       RateTrend `json:"trend"`
	Reason      string    `json:"reason,omitempty"`
}

type FeatureMetric struct {
	Feature    string     `json:"feature"`
	Enabled    bool       `json:"enabled"`
	Configured bool       `json:"configured"`
	Used       bool       `json:"used"`
	Rate       RateMetric `json:"rate"`
}

type ClusterMetric struct {
	Registered         int64       `json:"registered"`
	CurrentlyConnected int64       `json:"currentlyConnected"`
	RecentlyActive     int64       `json:"recentlyActive"`
	ObservedAt         time.Time   `json:"observedAt"`
	RecentWindowStart  time.Time   `json:"recentWindowStart"`
	ActivelyManaged    CountMetric `json:"activelyManaged"`
}

type AdoptionView struct {
	Meta                 ViewMeta        `json:"meta"`
	ActiveUsers          CountMetric     `json:"activeUsers"`
	Logins               CountMetric     `json:"logins"`
	ActiveOrganizations  CountMetric     `json:"activeOrganizations"`
	IsActiveOrganization *bool           `json:"isActiveOrganization,omitempty"`
	Clusters             ClusterMetric   `json:"clusters"`
	Features             []FeatureMetric `json:"features"`
}

type ReachEvaluation struct {
	Value              int64
	WindowStart        time.Time
	WindowEnd          time.Time
	SourceQueryVersion string
	AggregateAsOf      time.Time
	RuleVersion        string
}

type DORAView struct {
	Month                         string    `json:"month"`
	Start                         time.Time `json:"start"`
	End                           time.Time `json:"end"`
	Status                        string    `json:"status"`
	Reason                        string    `json:"reason,omitempty"`
	ChangeLeadTimeHours           *float64  `json:"changeLeadTimeHours"`
	DeploymentsPerWeek            *float64  `json:"deploymentsPerWeek"`
	FailedDeploymentRecoveryHours *float64  `json:"failedDeploymentRecoveryHours"`
	ChangeFailRate                *float64  `json:"changeFailRate"`
	DeploymentReworkRate          *float64  `json:"deploymentReworkRate"`
}

type Service struct {
	store  *Store
	limits planlimits.Evaluator
	now    func() time.Time
}

func NewService(store *Store, limits planlimits.Evaluator) *Service {
	return &Service{store: store, limits: limits, now: time.Now}
}

func (s *Service) Snapshot(ctx context.Context, scope, orgID string, window Window) (AdoptionView, error) {
	if scope != ScopeOrganization && scope != ScopeInstance {
		return AdoptionView{}, fmt.Errorf("adoption: invalid scope %q", scope)
	}
	state, err := s.store.RefreshState(ctx)
	if err != nil {
		return AdoptionView{}, err
	}
	if state.SourceWatermark == nil {
		return s.unknownSnapshot(ctx, scope, orgID, window, ViewMeta{Window: window, RuleVersion: state.RuleVersion}, "no_refresh")
	}
	asOf := state.SourceWatermark.UTC()
	start, end, err := WindowBounds(asOf, window)
	if err != nil {
		return AdoptionView{}, err
	}
	fresh, reason, err := s.aggregateFreshness(ctx, state, scope, orgID, window, start)
	if err != nil {
		return AdoptionView{}, err
	}
	view := AdoptionView{Meta: ViewMeta{Window: window, Start: start, End: end, AsOf: asOf,
		LastSuccessfulRefresh: state.LastSuccessAt, SourceWatermark: state.SourceWatermark, CoverageStart: state.CoverageStart,
		RefreshStatus: "fresh", StaleReason: reason, RuleVersion: state.RuleVersion}}
	if !fresh {
		view.Meta.RefreshStatus = "stale"
	}
	aggregate, err := s.store.Snapshot(ctx, scope, orgID, window, asOf)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return s.unknownSnapshot(ctx, scope, orgID, window, view.Meta, "no_snapshot")
		}
		return AdoptionView{}, err
	}
	duration, _ := window.Duration()
	if fresh && !rollingSnapshotComplete(aggregate, start) {
		fresh = false
		reason = "incomplete_snapshot"
		view.Meta.RefreshStatus = "stale"
		view.Meta.StaleReason = reason
	}
	previousAsOf := asOf.Add(-duration)
	previousStart := previousAsOf.Add(-duration)
	previousGap, err := s.store.CoverageGapReason(ctx, scope, orgID, previousStart, previousAsOf)
	if err != nil {
		return AdoptionView{}, err
	}
	previous, previousErr := s.store.Snapshot(ctx, scope, orgID, window, previousAsOf)
	var previousUsers, previousLogins, previousOrgs, previousClusters *int64
	if previousGap == "" && previousErr == nil && rollingSnapshotComplete(previous, previousStart) {
		previousUsers = &previous.ActiveUsers
		previousLogins = &previous.Logins
		previousOrgs = &previous.ActiveOrganizations
		previousClusters = &previous.ActivelyManagedClusters
	}
	view.ActiveUsers = countMetric(aggregate.ActiveUsers, previousUsers, fresh, reason, true)
	view.Logins = countMetric(aggregate.Logins, previousLogins, fresh, reason, false)
	view.ActiveOrganizations = countMetric(aggregate.ActiveOrganizations, previousOrgs, fresh, reason, false)
	if scope == ScopeOrganization {
		active := aggregate.ActiveOrganizations == 1
		view.IsActiveOrganization = &active
	}
	current, err := s.store.CurrentClusters(ctx, scope, orgID, window, s.now().UTC())
	if err != nil {
		return AdoptionView{}, err
	}
	view.Clusters = ClusterMetric{Registered: current.Registered, CurrentlyConnected: current.CurrentlyConnected,
		RecentlyActive: current.RecentlyActive, ObservedAt: current.ObservedAt, RecentWindowStart: current.ObservedAt.Add(-duration),
		ActivelyManaged: countMetric(aggregate.ActivelyManagedClusters, previousClusters, fresh, reason, false)}
	for _, feature := range []string{FeatureDeployments, FeatureApprovals, FeatureFleetRollouts} {
		featureAggregate, err := s.store.FeatureSnapshot(ctx, scope, orgID, feature, window, asOf)
		if errors.Is(err, pgx.ErrNoRows) {
			view.Features = append(view.Features, FeatureMetric{Feature: feature,
				Rate: RateMetric{Status: "unknown", Reason: "no_snapshot", Trend: RateTrend{Status: "unknown", Reason: "no_snapshot"}}})
			continue
		}
		if err != nil {
			return AdoptionView{}, err
		}
		metric := FeatureMetric{Feature: feature, Enabled: featureAggregate.EligibleOrganizations > 0,
			Configured: featureAggregate.ConfiguredOrganizations > 0, Used: featureAggregate.UsingOrganizations > 0,
			Rate: RateMetric{Numerator: featureAggregate.UsingOrganizations, Denominator: featureAggregate.EligibleOrganizations}}
		featureFresh := fresh
		featureReason := reason
		if featureFresh && !featureSnapshotComplete(featureAggregate, start) {
			featureFresh = false
			featureReason = "incomplete_snapshot"
		}
		switch {
		case !featureFresh:
			metric.Rate.Status = "unknown"
			metric.Rate.Reason = featureReason
			metric.Rate.Trend = RateTrend{Status: "unknown", Reason: featureReason}
		case featureAggregate.EligibleOrganizations == 0:
			metric.Rate.Status = "not_applicable"
			metric.Rate.Trend = RateTrend{Status: "not_applicable"}
		default:
			metric.Rate.Status = "ok"
			rate := float64(featureAggregate.UsingOrganizations) / float64(featureAggregate.EligibleOrganizations)
			percentage := rate * 100
			metric.Rate.Rate = &rate
			metric.Rate.Percentage = &percentage
			previousFeature, previousErr := s.store.FeatureSnapshot(ctx, scope, orgID, feature, window, previousAsOf)
			var previousRate *float64
			if previousGap == "" && previousErr == nil && previousFeature.EligibleOrganizations > 0 && featureSnapshotComplete(previousFeature, previousStart) {
				value := float64(previousFeature.UsingOrganizations) / float64(previousFeature.EligibleOrganizations)
				previousRate = &value
			}
			metric.Rate.Trend = CompareRateTrend(rate, previousRate)
		}
		view.Features = append(view.Features, metric)
	}
	return view, nil
}

func rollingSnapshotComplete(snapshot RollingAggregate, windowStart time.Time) bool {
	return snapshot.Complete && snapshot.CoverageStart != nil && !snapshot.CoverageStart.After(windowStart)
}

func featureSnapshotComplete(snapshot FeatureAggregate, windowStart time.Time) bool {
	return snapshot.Complete && snapshot.CoverageStart != nil && !snapshot.CoverageStart.After(windowStart)
}

func (s *Service) aggregateFreshness(ctx context.Context, state RefreshState, scope, orgID string, window Window, start time.Time) (bool, string, error) {
	fresh, reason := freshState(state, start, s.now().UTC())
	if !fresh {
		return false, reason, nil
	}
	pending, err := s.store.RepairPendingFor(ctx, scope, orgID, window)
	if err != nil {
		return false, "", err
	}
	if pending {
		return false, "repair_pending", nil
	}
	end := state.SourceWatermark.UTC()
	gap, err := s.store.CoverageGapReason(ctx, scope, orgID, start, end)
	if err != nil {
		return false, "", err
	}
	if gap != "" {
		return false, gap, nil
	}
	return true, "", nil
}

func freshState(state RefreshState, windowStart, now time.Time) (bool, string) {
	if state.LastErrorCode != "" {
		return false, state.LastErrorCode
	}
	if state.LastSuccessAt == nil || state.SourceWatermark == nil {
		return false, "no_refresh"
	}
	if state.CoverageStart == nil || state.CoverageStart.After(windowStart) {
		return false, "source_history_unavailable"
	}
	if now.Add(5*time.Minute).Before(state.LastSuccessAt.UTC()) || now.Add(5*time.Minute).Before(state.SourceWatermark.UTC()) {
		return false, "clock_skew"
	}
	if now.Sub(state.LastSuccessAt.UTC()) > 5*time.Minute || now.Sub(state.SourceWatermark.UTC()) > 5*time.Minute {
		return false, "stale"
	}
	return true, ""
}

func countMetric(value int64, previous *int64, fresh bool, reason string, cohort bool) CountMetric {
	current := value
	metric := CountMetric{Status: "ok", Value: &current, SmallCohort: cohort && IsSmallCohort(value), Trend: CompareCountTrend(value, previous)}
	if !fresh {
		metric.Status = "unknown"
		metric.Reason = reason
		metric.Trend = CountTrend{Status: "unknown", Reason: reason}
	}
	return metric
}

func unknownCount(reason string) CountMetric {
	return CountMetric{Status: "unknown", Reason: reason, Trend: CountTrend{Status: "unknown", Reason: reason}}
}

func (s *Service) unknownSnapshot(ctx context.Context, scope, orgID string, window Window, meta ViewMeta, reason string) (AdoptionView, error) {
	meta.RefreshStatus = "unknown"
	meta.StaleReason = reason
	view := AdoptionView{Meta: meta, ActiveUsers: unknownCount(reason), Logins: unknownCount(reason),
		ActiveOrganizations: unknownCount(reason)}
	view.Clusters.ActivelyManaged = unknownCount(reason)
	duration, err := window.Duration()
	if err != nil {
		return AdoptionView{}, err
	}
	now := s.now().UTC()
	current, err := s.store.CurrentClusters(ctx, scope, orgID, window, now)
	if err != nil {
		return AdoptionView{}, err
	}
	view.Clusters.Registered = current.Registered
	view.Clusters.CurrentlyConnected = current.CurrentlyConnected
	view.Clusters.RecentlyActive = current.RecentlyActive
	view.Clusters.ObservedAt = current.ObservedAt
	view.Clusters.RecentWindowStart = now.Add(-duration)
	for _, feature := range []string{FeatureDeployments, FeatureApprovals, FeatureFleetRollouts} {
		view.Features = append(view.Features, FeatureMetric{Feature: feature,
			Rate: RateMetric{Status: "unknown", Reason: reason, Trend: RateTrend{Status: "unknown", Reason: reason}}})
	}
	return view, nil
}

func (s *Service) EvaluateReach(ctx context.Context, ownerScope, orgID, population string, window Window) (ReachEvaluation, error) {
	state, err := s.store.RefreshState(ctx)
	if err != nil {
		return ReachEvaluation{}, err
	}
	if state.SourceWatermark == nil {
		return ReachEvaluation{}, ErrAggregateUnavailable
	}
	asOf := state.SourceWatermark.UTC()
	start, end, err := WindowBounds(asOf, window)
	if err != nil {
		return ReachEvaluation{}, err
	}
	fresh, _, err := s.aggregateFreshness(ctx, state, ownerScope, orgID, window, start)
	if err != nil {
		return ReachEvaluation{}, err
	}
	if !fresh {
		return ReachEvaluation{}, ErrAggregateUnavailable
	}
	aggregate, err := s.store.Snapshot(ctx, ownerScope, orgID, window, asOf)
	if err != nil {
		return ReachEvaluation{}, fmt.Errorf("%w: %v", ErrAggregateUnavailable, err)
	}
	if !rollingSnapshotComplete(aggregate, start) {
		return ReachEvaluation{}, ErrAggregateUnavailable
	}
	var value int64
	var queryPopulation string
	switch population {
	case "active_users":
		value, queryPopulation = aggregate.ActiveUsers, "active_users"
	case "active_organizations":
		value, queryPopulation = aggregate.ActiveOrganizations, "active_organizations"
	case "active_clusters":
		value, queryPopulation = aggregate.ActivelyManagedClusters, "active_clusters"
	default:
		return ReachEvaluation{}, fmt.Errorf("adoption: invalid Reach population %q", population)
	}
	scope := "org"
	if ownerScope == ScopeInstance {
		scope = "instance"
	}
	return ReachEvaluation{Value: value, WindowStart: start, WindowEnd: end,
		SourceQueryVersion: "reach." + scope + "." + queryPopulation + ".v1", AggregateAsOf: asOf, RuleVersion: RuleVersion}, nil
}

func (s *Service) DORA(ctx context.Context, scope, orgID, month string) (DORAView, error) {
	start, err := time.Parse("2006-01", month)
	if err != nil || start.Format("2006-01") != month {
		return DORAView{}, fmt.Errorf("adoption: DORA month must be YYYY-MM")
	}
	start = time.Date(start.Year(), start.Month(), 1, 0, 0, 0, 0, time.UTC)
	return DORAView{Month: month, Start: start, End: start.AddDate(0, 1, 0), Status: "unknown", Reason: "no_reviewed_result"}, nil
}
