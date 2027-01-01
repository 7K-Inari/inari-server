package adoption

import (
	"context"
	"fmt"
	"time"
)

type OrganizationInfo struct {
	ID          string `json:"id"`
	Slug        string `json:"slug"`
	DisplayName string `json:"displayName"`
}

type OrganizationAdoptionView struct {
	Organization OrganizationInfo `json:"organization"`
	Adoption     AdoptionView     `json:"adoption"`
}

func (s *Store) ListOrganizations(ctx context.Context, after string, limit int) ([]OrganizationInfo, string, error) {
	if limit < 1 || limit > 100 {
		return nil, "", fmt.Errorf("adoption: organization limit must be between 1 and 100")
	}
	started := after != ""
	rows, err := s.database.Pool.Query(ctx, `SELECT id,slug,display_name FROM organizations
		WHERE status='active' AND ((NOT $1) OR id>$2) ORDER BY id LIMIT $3`, started, after, limit+1)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	items := []OrganizationInfo{}
	for rows.Next() {
		var item OrganizationInfo
		if err := rows.Scan(&item.ID, &item.Slug, &item.DisplayName); err != nil {
			return nil, "", err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(items) > limit {
		items = items[:limit]
		next = items[len(items)-1].ID
	}
	return items, next, nil
}

type featurePageKey struct {
	orgID, feature, asOf string
}

type organizationSnapshotBatch struct {
	aggregates   map[string]RollingAggregate
	features     map[featurePageKey]FeatureAggregate
	current      map[string]ClusterCurrentState
	repairs      map[string]bool
	currentGaps  map[string]string
	previousGaps map[string]string
}

// ListOrganizationSnapshots uses a fixed number of set-based queries for the
// page. It never calls Snapshot per organization.
func (s *Service) ListOrganizationSnapshots(ctx context.Context, window Window, after string, limit int) ([]OrganizationAdoptionView, string, error) {
	organizations, next, err := s.store.ListOrganizations(ctx, after, limit)
	if err != nil || len(organizations) == 0 {
		return []OrganizationAdoptionView{}, next, err
	}
	state, err := s.store.RefreshState(ctx)
	if err != nil {
		return nil, "", err
	}
	orgIDs := make([]string, 0, len(organizations))
	for _, organization := range organizations {
		orgIDs = append(orgIDs, organization.ID)
	}
	now := s.now().UTC()
	duration, err := window.Duration()
	if err != nil {
		return nil, "", err
	}
	batch := &organizationSnapshotBatch{
		aggregates: map[string]RollingAggregate{}, features: map[featurePageKey]FeatureAggregate{},
		current: map[string]ClusterCurrentState{}, repairs: map[string]bool{},
		currentGaps: map[string]string{}, previousGaps: map[string]string{},
	}
	if err := s.store.loadOrganizationCurrentClusters(ctx, batch, orgIDs, window, now); err != nil {
		return nil, "", err
	}
	var asOf, previousAsOf time.Time
	if state.SourceWatermark != nil {
		asOf = state.SourceWatermark.UTC()
		previousAsOf = asOf.Add(-duration)
		if err := s.store.loadOrganizationSnapshotRows(ctx, batch, orgIDs, window, asOf, previousAsOf); err != nil {
			return nil, "", err
		}
		if err := s.store.loadOrganizationFeatureRows(ctx, batch, orgIDs, window, asOf, previousAsOf); err != nil {
			return nil, "", err
		}
		if err := s.store.loadOrganizationRepairAndGapRows(ctx, batch, orgIDs, window, asOf, previousAsOf); err != nil {
			return nil, "", err
		}
	}
	items := make([]OrganizationAdoptionView, 0, len(organizations))
	for _, organization := range organizations {
		view := buildOrganizationPageView(state, batch, organization.ID, window, asOf, previousAsOf, now)
		items = append(items, OrganizationAdoptionView{Organization: organization, Adoption: view})
	}
	return items, next, nil
}

func organizationAggregateKey(orgID string, asOf time.Time) string {
	return orgID + "\x00" + asOf.UTC().Format(time.RFC3339Nano)
}

func (s *Store) loadOrganizationCurrentClusters(ctx context.Context, batch *organizationSnapshotBatch, orgIDs []string, window Window, observedAt time.Time) error {
	duration, _ := window.Duration()
	rows, err := s.database.Pool.Query(ctx, `SELECT c.org_id,count(*),
		count(*) FILTER (WHERE EXISTS(SELECT 1 FROM agent_sessions a WHERE a.cluster_id=c.id AND a.expires_at>$2)),
		count(*) FILTER (WHERE c.last_seen_at>=$3 AND c.last_seen_at<$2)
		FROM clusters c WHERE c.org_id=ANY($1) AND c.connected_at IS NOT NULL AND c.state<>'decommissioned' GROUP BY c.org_id`,
		orgIDs, observedAt, observedAt.Add(-duration))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var orgID string
		state := ClusterCurrentState{ObservedAt: observedAt}
		if err := rows.Scan(&orgID, &state.Registered, &state.CurrentlyConnected, &state.RecentlyActive); err != nil {
			return err
		}
		batch.current[orgID] = state
	}
	return rows.Err()
}

func (s *Store) loadOrganizationSnapshotRows(ctx context.Context, batch *organizationSnapshotBatch, orgIDs []string, window Window, asOf, previousAsOf time.Time) error {
	rows, err := s.database.Pool.Query(ctx, `SELECT org_id,as_of,active_users,logins,active_organizations,actively_managed_clusters,complete,coverage_start
		FROM adoption_rolling_aggregates WHERE scope='organization' AND org_id=ANY($1) AND window_key=$2 AND rule_version=$3
		  AND as_of=ANY($4::timestamptz[])`, orgIDs, string(window), RuleVersion, []time.Time{asOf, previousAsOf})
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var orgID string
		var rowAsOf time.Time
		aggregate := RollingAggregate{Scope: ScopeOrganization, Window: window, RuleVersion: RuleVersion}
		if err := rows.Scan(&orgID, &rowAsOf, &aggregate.ActiveUsers, &aggregate.Logins, &aggregate.ActiveOrganizations,
			&aggregate.ActivelyManagedClusters, &aggregate.Complete, &aggregate.CoverageStart); err != nil {
			return err
		}
		aggregate.OrgID, aggregate.AsOf = orgID, rowAsOf
		batch.aggregates[organizationAggregateKey(orgID, rowAsOf)] = aggregate
	}
	return rows.Err()
}

func (s *Store) loadOrganizationFeatureRows(ctx context.Context, batch *organizationSnapshotBatch, orgIDs []string, window Window, asOf, previousAsOf time.Time) error {
	rows, err := s.database.Pool.Query(ctx, `SELECT org_id,feature,as_of,eligible_organizations,configured_organizations,using_organizations,complete,coverage_start
		FROM adoption_feature_rolling WHERE scope='organization' AND org_id=ANY($1) AND window_key=$2 AND rule_version=$3
		  AND as_of=ANY($4::timestamptz[])`, orgIDs, string(window), RuleVersion, []time.Time{asOf, previousAsOf})
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var orgID, feature string
		var rowAsOf time.Time
		var aggregate FeatureAggregate
		if err := rows.Scan(&orgID, &feature, &rowAsOf, &aggregate.EligibleOrganizations, &aggregate.ConfiguredOrganizations,
			&aggregate.UsingOrganizations, &aggregate.Complete, &aggregate.CoverageStart); err != nil {
			return err
		}
		batch.features[featurePageKey{orgID, feature, rowAsOf.UTC().Format(time.RFC3339Nano)}] = aggregate
	}
	return rows.Err()
}

func (s *Store) loadOrganizationRepairAndGapRows(ctx context.Context, batch *organizationSnapshotBatch, orgIDs []string, window Window, asOf, previousAsOf time.Time) error {
	repairRows, err := s.database.Pool.Query(ctx, `SELECT org_id FROM adoption_repair_windows
		WHERE scope='organization' AND org_id=ANY($1) AND window_key=$2 AND rule_version=$3`, orgIDs, string(window), RuleVersion)
	if err != nil {
		return err
	}
	for repairRows.Next() {
		var orgID string
		if err := repairRows.Scan(&orgID); err != nil {
			repairRows.Close()
			return err
		}
		batch.repairs[orgID] = true
	}
	repairRows.Close()
	if err := repairRows.Err(); err != nil {
		return err
	}
	duration, _ := window.Duration()
	start := asOf.Add(-duration)
	previousStart := previousAsOf.Add(-duration)
	gapRows, err := s.database.Pool.Query(ctx, `SELECT org_id,occurred_at,reason FROM adoption_coverage_gaps
		WHERE org_id=ANY($1) AND occurred_at>=$2 AND occurred_at<$3 ORDER BY occurred_at,gap_key`, orgIDs, previousStart, asOf)
	if err != nil {
		return err
	}
	defer gapRows.Close()
	for gapRows.Next() {
		var orgID, reason string
		var occurredAt time.Time
		if err := gapRows.Scan(&orgID, &occurredAt, &reason); err != nil {
			return err
		}
		if occurredAt.Before(previousAsOf) {
			if _, exists := batch.previousGaps[orgID]; !exists {
				batch.previousGaps[orgID] = reason
			}
		} else if !occurredAt.Before(start) {
			if _, exists := batch.currentGaps[orgID]; !exists {
				batch.currentGaps[orgID] = reason
			}
		}
	}
	return gapRows.Err()
}

func buildOrganizationPageView(state RefreshState, batch *organizationSnapshotBatch, orgID string, window Window, asOf, previousAsOf, now time.Time) AdoptionView {
	duration, _ := window.Duration()
	current := batch.current[orgID]
	if current.ObservedAt.IsZero() {
		current.ObservedAt = now
	}
	if state.SourceWatermark == nil {
		return unknownOrganizationPageView(ViewMeta{Window: window, RuleVersion: state.RuleVersion}, "no_refresh", current, duration, now)
	}
	start := asOf.Add(-duration)
	previousStart := previousAsOf.Add(-duration)
	fresh, reason := freshState(state, start, now)
	if fresh && batch.repairs[orgID] {
		fresh, reason = false, "repair_pending"
	}
	if fresh && batch.currentGaps[orgID] != "" {
		fresh, reason = false, batch.currentGaps[orgID]
	}
	view := AdoptionView{Meta: ViewMeta{Window: window, Start: start, End: asOf, AsOf: asOf,
		LastSuccessfulRefresh: state.LastSuccessAt, SourceWatermark: state.SourceWatermark, CoverageStart: state.CoverageStart,
		RefreshStatus: "fresh", StaleReason: reason, RuleVersion: state.RuleVersion}}
	if !fresh {
		view.Meta.RefreshStatus = "stale"
	}
	aggregate, ok := batch.aggregates[organizationAggregateKey(orgID, asOf)]
	if !ok {
		return unknownOrganizationPageView(view.Meta, "no_snapshot", current, duration, now)
	}
	if fresh && !rollingSnapshotComplete(aggregate, start) {
		fresh, reason = false, "incomplete_snapshot"
		view.Meta.RefreshStatus = "stale"
		view.Meta.StaleReason = reason
	}
	previousGap := batch.previousGaps[orgID]
	previous, previousOK := batch.aggregates[organizationAggregateKey(orgID, previousAsOf)]
	var previousUsers, previousLogins, previousOrgs, previousClusters *int64
	if previousGap == "" && previousOK && rollingSnapshotComplete(previous, previousStart) {
		previousUsers, previousLogins = &previous.ActiveUsers, &previous.Logins
		previousOrgs, previousClusters = &previous.ActiveOrganizations, &previous.ActivelyManagedClusters
	}
	view.ActiveUsers = countMetric(aggregate.ActiveUsers, previousUsers, fresh, reason, true)
	view.Logins = countMetric(aggregate.Logins, previousLogins, fresh, reason, false)
	view.ActiveOrganizations = countMetric(aggregate.ActiveOrganizations, previousOrgs, fresh, reason, false)
	active := aggregate.ActiveOrganizations == 1
	view.IsActiveOrganization = &active
	view.Clusters = ClusterMetric{Registered: current.Registered, CurrentlyConnected: current.CurrentlyConnected,
		RecentlyActive: current.RecentlyActive, ObservedAt: current.ObservedAt, RecentWindowStart: current.ObservedAt.Add(-duration),
		ActivelyManaged: countMetric(aggregate.ActivelyManagedClusters, previousClusters, fresh, reason, false)}
	for _, feature := range []string{FeatureDeployments, FeatureApprovals, FeatureFleetRollouts} {
		featureAggregate, exists := batch.features[featurePageKey{orgID, feature, asOf.Format(time.RFC3339Nano)}]
		if !exists {
			view.Features = append(view.Features, FeatureMetric{Feature: feature,
				Rate: RateMetric{Status: "unknown", Reason: "no_snapshot", Trend: RateTrend{Status: "unknown", Reason: "no_snapshot"}}})
			continue
		}
		metric := FeatureMetric{Feature: feature, Enabled: featureAggregate.EligibleOrganizations > 0,
			Configured: featureAggregate.ConfiguredOrganizations > 0, Used: featureAggregate.UsingOrganizations > 0,
			Rate: RateMetric{Numerator: featureAggregate.UsingOrganizations, Denominator: featureAggregate.EligibleOrganizations}}
		featureFresh, featureReason := fresh, reason
		if featureFresh && !featureSnapshotComplete(featureAggregate, start) {
			featureFresh, featureReason = false, "incomplete_snapshot"
		}
		switch {
		case !featureFresh:
			metric.Rate.Status, metric.Rate.Reason = "unknown", featureReason
			metric.Rate.Trend = RateTrend{Status: "unknown", Reason: featureReason}
		case featureAggregate.EligibleOrganizations == 0:
			metric.Rate.Status = "not_applicable"
			metric.Rate.Trend = RateTrend{Status: "not_applicable"}
		default:
			metric.Rate.Status = "ok"
			rate := float64(featureAggregate.UsingOrganizations) / float64(featureAggregate.EligibleOrganizations)
			percentage := rate * 100
			metric.Rate.Rate, metric.Rate.Percentage = &rate, &percentage
			previousFeature, previousExists := batch.features[featurePageKey{orgID, feature, previousAsOf.Format(time.RFC3339Nano)}]
			var previousRate *float64
			if previousGap == "" && previousExists && previousFeature.EligibleOrganizations > 0 && featureSnapshotComplete(previousFeature, previousStart) {
				value := float64(previousFeature.UsingOrganizations) / float64(previousFeature.EligibleOrganizations)
				previousRate = &value
			}
			metric.Rate.Trend = CompareRateTrend(rate, previousRate)
		}
		view.Features = append(view.Features, metric)
	}
	return view
}

func unknownOrganizationPageView(meta ViewMeta, reason string, current ClusterCurrentState, duration time.Duration, now time.Time) AdoptionView {
	meta.RefreshStatus, meta.StaleReason = "unknown", reason
	view := AdoptionView{Meta: meta, ActiveUsers: unknownCount(reason), Logins: unknownCount(reason), ActiveOrganizations: unknownCount(reason)}
	view.Clusters = ClusterMetric{Registered: current.Registered, CurrentlyConnected: current.CurrentlyConnected,
		RecentlyActive: current.RecentlyActive, ObservedAt: current.ObservedAt, RecentWindowStart: current.ObservedAt.Add(-duration),
		ActivelyManaged: unknownCount(reason)}
	if view.Clusters.ObservedAt.IsZero() {
		view.Clusters.ObservedAt = now
		view.Clusters.RecentWindowStart = now.Add(-duration)
	}
	for _, feature := range []string{FeatureDeployments, FeatureApprovals, FeatureFleetRollouts} {
		view.Features = append(view.Features, FeatureMetric{Feature: feature,
			Rate: RateMetric{Status: "unknown", Reason: reason, Trend: RateTrend{Status: "unknown", Reason: reason}}})
	}
	return view
}
