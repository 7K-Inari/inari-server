package adoption

import (
	"context"
	"fmt"
	"time"

	"github.com/7K-Inari/inari-server/internal/db"
)

func (s *Store) verifyProjection(ctx context.Context, request BackfillRequest, result *BackfillResult) error {
	rows, err := s.database.Pool.Query(ctx, `SELECT fact_key FROM adoption_activity_facts
		WHERE occurred_at>=$1 AND occurred_at<$2 AND ($3='' OR org_id=$3)
		  AND ($4::timestamptz IS NULL OR occurred_at>=$4::timestamptz)
		  AND source IN ('audit_hot','audit_archive','outbox') ORDER BY fact_key`, request.From, request.To, request.OrgID, result.detailFloor)
	if err != nil {
		return fmt.Errorf("adoption: verify unexpected facts: %w", err)
	}
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			rows.Close()
			return err
		}
		if _, ok := result.expectedFacts[key]; !ok {
			result.Mismatches++
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	gapRows, err := s.database.Pool.Query(ctx, `SELECT gap_key FROM adoption_coverage_gaps
		WHERE occurred_at>=$1 AND occurred_at<$2 AND ($3='' OR org_id=$3) AND gap_key LIKE 'audit:%'
		  AND ($4::timestamptz IS NULL OR occurred_at>=$4::timestamptz)`, request.From, request.To, request.OrgID, result.detailFloor)
	if err != nil {
		return err
	}
	for gapRows.Next() {
		var key string
		if err := gapRows.Scan(&key); err != nil {
			gapRows.Close()
			return err
		}
		if _, ok := result.expectedGaps[key]; !ok {
			result.Mismatches++
		}
	}
	gapRows.Close()
	if err := gapRows.Err(); err != nil {
		return err
	}
	if err := s.verifyRollingAggregates(ctx, request, result); err != nil {
		return err
	}
	if err := s.verifyFeatureRollingAggregates(ctx, request, result); err != nil {
		return err
	}
	if err := s.verifyDailyAggregates(ctx, request, result); err != nil {
		return err
	}
	return s.verifyFeatureDailyAggregates(ctx, request, result)
}

func (s *Store) verifyRollingAggregates(ctx context.Context, request BackfillRequest, result *BackfillResult) error {
	var coverageStart, detailFloor *time.Time
	if err := s.database.Pool.QueryRow(ctx, `SELECT coverage_start,detail_retention_floor FROM adoption_refresh_state WHERE id=1`).Scan(&coverageStart, &detailFloor); err != nil {
		return err
	}
	rows, err := s.database.Pool.Query(ctx, `SELECT scope,org_id,window_key,as_of,active_users,logins,active_organizations,actively_managed_clusters,complete,coverage_start
		FROM adoption_rolling_aggregates WHERE as_of>=$1 AND as_of<=$2 AND rule_version=$3
		  AND ($4='' OR (scope='organization' AND org_id=$4)) ORDER BY scope,org_id,window_key,as_of`, request.From, request.To, RuleVersion, request.OrgID)
	if err != nil {
		return fmt.Errorf("adoption: select rolling verification rows: %w", err)
	}
	type aggregateKey struct {
		scope, orgID string
		window       Window
		asOf         time.Time
	}
	type storedRow struct {
		scope, orgID  string
		window        Window
		asOf          time.Time
		values        [4]int64
		complete      bool
		coverageStart *time.Time
	}
	var stored []storedRow
	seen := map[aggregateKey]bool{}
	timelines := map[time.Time]bool{}
	currentCheckpoints := map[time.Time]bool{}
	representedOrganizations := map[time.Time]map[string]bool{}
	for rows.Next() {
		var row storedRow
		if err := rows.Scan(&row.scope, &row.orgID, &row.window, &row.asOf, &row.values[0], &row.values[1], &row.values[2], &row.values[3], &row.complete, &row.coverageStart); err != nil {
			rows.Close()
			return err
		}
		stored = append(stored, row)
		seen[aggregateKey{row.scope, row.orgID, row.window, row.asOf}] = true
		timelines[row.asOf] = true
		if row.scope == ScopeOrganization {
			if representedOrganizations[row.asOf] == nil {
				representedOrganizations[row.asOf] = map[string]bool{}
			}
			representedOrganizations[row.asOf][row.orgID] = true
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	checkpoints, err := s.database.Pool.Query(ctx, `SELECT last_as_of FROM adoption_window_state WHERE last_as_of IS NOT NULL`)
	if err != nil {
		return err
	}
	for checkpoints.Next() {
		var asOf time.Time
		if err := checkpoints.Scan(&asOf); err != nil {
			checkpoints.Close()
			return err
		}
		if !asOf.Before(request.From) && !asOf.After(request.To) {
			timelines[asOf] = true
			currentCheckpoints[asOf] = true
		}
	}
	checkpoints.Close()
	if err := checkpoints.Err(); err != nil {
		return err
	}
	for _, row := range stored {
		duration, _ := row.window.Duration()
		start := row.asOf.Add(-duration)
		numericVerifiable := detailFloor == nil || !start.Before(*detailFloor)
		mismatch := false
		var expected [4]int64
		if numericVerifiable {
			expected, err = expectedAggregate(ctx, s.database.Pool, row.scope, row.orgID, start, row.asOf)
			if err != nil {
				return err
			}
		}
		if row.scope == ScopeInstance {
			activeOrganizations, err := expectedInstanceActiveOrganizations(ctx, s.database.Pool, row.window, row.asOf)
			if err != nil {
				return err
			}
			if numericVerifiable {
				expected[2] = activeOrganizations
			} else if row.values[2] != activeOrganizations {
				mismatch = true
			}
		}
		if numericVerifiable && expected != row.values {
			mismatch = true
		}
		complete := snapshotDataComplete(coverageStart, detailFloor, start)
		if complete != row.complete || !sameOptionalTime(coverageStart, row.coverageStart) {
			mismatch = true
		}
		if mismatch {
			result.Mismatches++
		}
	}
	organizations, err := s.storeVerificationOrganizations(ctx, request.OrgID)
	if err != nil {
		return err
	}
	for asOf := range timelines {
		expectedOrganizations := map[string]bool{}
		for orgID := range representedOrganizations[asOf] {
			expectedOrganizations[orgID] = true
		}
		if currentCheckpoints[asOf] {
			for _, organization := range organizations {
				if !organization.createdAt.After(asOf) {
					expectedOrganizations[organization.id] = true
				}
			}
		}
		for _, window := range adoptionWindows {
			for orgID := range expectedOrganizations {
				if !seen[aggregateKey{ScopeOrganization, orgID, window, asOf}] {
					result.Mismatches++
				}
			}
			if request.OrgID == "" && !seen[aggregateKey{ScopeInstance, "", window, asOf}] {
				result.Mismatches++
			}
		}
	}
	return nil
}

type verificationOrganization struct {
	id        string
	createdAt time.Time
}

func (s *Store) storeVerificationOrganizations(ctx context.Context, orgID string) ([]verificationOrganization, error) {
	if orgID != "" {
		return []verificationOrganization{{id: orgID}}, nil
	}
	rows, err := s.database.Pool.Query(ctx, `SELECT id,created_at FROM organizations WHERE status='active' ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var organizations []verificationOrganization
	for rows.Next() {
		var organization verificationOrganization
		if err := rows.Scan(&organization.id, &organization.createdAt); err != nil {
			return nil, err
		}
		organizations = append(organizations, organization)
	}
	return organizations, rows.Err()
}

func expectedInstanceActiveOrganizations(ctx context.Context, q db.Querier, window Window, asOf time.Time) (int64, error) {
	var count int64
	err := q.QueryRow(ctx, `SELECT count(*) FROM adoption_rolling_aggregates
		WHERE scope='organization' AND window_key=$1 AND as_of=$2 AND rule_version=$3 AND active_organizations=1`,
		string(window), asOf, RuleVersion).Scan(&count)
	return count, err
}

func sameOptionalTime(left, right *time.Time) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return left.Equal(*right)
}

func (s *Store) verifyDailyAggregates(ctx context.Context, request BackfillRequest, result *BackfillResult) error {
	var detailFloor *time.Time
	if err := s.database.Pool.QueryRow(ctx, `SELECT detail_retention_floor FROM adoption_refresh_state WHERE id=1`).Scan(&detailFloor); err != nil {
		return err
	}
	rows, err := s.database.Pool.Query(ctx, `SELECT day,org_id,as_of,active_users,logins,
		CASE WHEN active_organization THEN 1 ELSE 0 END,actively_managed_clusters FROM adoption_org_daily
		WHERE as_of IS NOT NULL AND day>=$1::date AND day<=$2::date AND rule_version=$3 AND ($4='' OR org_id=$4)
		ORDER BY org_id,day`, request.From, request.To, RuleVersion, request.OrgID)
	if err != nil {
		return fmt.Errorf("adoption: select daily verification rows: %w", err)
	}
	type dailyRow struct {
		day, asOf time.Time
		orgID     string
		values    [4]int64
	}
	var stored []dailyRow
	for rows.Next() {
		var row dailyRow
		if err := rows.Scan(&row.day, &row.orgID, &row.asOf, &row.values[0], &row.values[1], &row.values[2], &row.values[3]); err != nil {
			rows.Close()
			return err
		}
		stored = append(stored, row)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, row := range stored {
		if row.asOf.After(request.To) || row.day.Before(request.From) && row.asOf.Before(request.From) {
			continue
		}
		if detailFloor != nil && row.day.Before(*detailFloor) {
			continue
		}
		expected, err := expectedAggregate(ctx, s.database.Pool, ScopeOrganization, row.orgID, row.day, row.asOf)
		if err != nil {
			return err
		}
		if expected != row.values {
			result.Mismatches++
		}
	}
	return nil
}

func (s *Store) verifyFeatureRollingAggregates(ctx context.Context, request BackfillRequest, result *BackfillResult) error {
	var coverageStart, detailFloor *time.Time
	if err := s.database.Pool.QueryRow(ctx, `SELECT coverage_start,detail_retention_floor FROM adoption_refresh_state WHERE id=1`).Scan(&coverageStart, &detailFloor); err != nil {
		return err
	}
	rows, err := s.database.Pool.Query(ctx, `SELECT scope,org_id,window_key,feature,as_of,eligible_organizations,configured_organizations,using_organizations,complete,coverage_start
		FROM adoption_feature_rolling WHERE as_of>=$1 AND as_of<=$2 AND rule_version=$3
		  AND ($4='' OR (scope='organization' AND org_id=$4)) ORDER BY scope,org_id,window_key,feature,as_of`, request.From, request.To, RuleVersion, request.OrgID)
	if err != nil {
		return err
	}
	type featureRow struct {
		scope, orgID, feature string
		window                Window
		asOf                  time.Time
		values                [3]int64
		complete              bool
		coverageStart         *time.Time
	}
	type featureGroup struct {
		window  Window
		feature string
		asOf    time.Time
	}
	var stored []featureRow
	organizationGroups := map[featureGroup]bool{}
	instanceSeen := map[featureGroup]bool{}
	for rows.Next() {
		var row featureRow
		if err := rows.Scan(&row.scope, &row.orgID, &row.window, &row.feature, &row.asOf, &row.values[0], &row.values[1], &row.values[2], &row.complete, &row.coverageStart); err != nil {
			rows.Close()
			return err
		}
		stored = append(stored, row)
		group := featureGroup{row.window, row.feature, row.asOf}
		if row.scope == ScopeOrganization {
			organizationGroups[group] = true
		} else {
			instanceSeen[group] = true
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, row := range stored {
		duration, _ := row.window.Duration()
		start := row.asOf.Add(-duration)
		if row.scope == ScopeOrganization {
			usageVerifiable := detailFloor == nil || !start.Before(*detailFloor)
			expected := int64(0)
			if usageVerifiable {
				used, err := expectedFeatureUse(ctx, s.database.Pool, row.orgID, row.feature, start, row.asOf)
				if err != nil {
					return err
				}
				if row.values[0] > 0 && used {
					expected = 1
				}
			}
			complete := snapshotDataComplete(coverageStart, detailFloor, start)
			if usageVerifiable && row.values[2] != expected || row.complete != complete || !sameOptionalTime(row.coverageStart, coverageStart) {
				result.Mismatches++
			}
			continue
		}
		var eligible, configured, using int64
		var complete *bool
		var coverage *time.Time
		if err := s.database.Pool.QueryRow(ctx, `SELECT COALESCE(sum(eligible_organizations),0),COALESCE(sum(configured_organizations),0),COALESCE(sum(using_organizations),0),
			bool_and(complete),max(coverage_start) FROM adoption_feature_rolling
			WHERE scope='organization' AND window_key=$1 AND feature=$2 AND as_of=$3 AND rule_version=$4`,
			string(row.window), row.feature, row.asOf, RuleVersion).Scan(&eligible, &configured, &using, &complete, &coverage); err != nil {
			return err
		}
		if row.values != ([3]int64{eligible, configured, using}) || complete == nil || row.complete != *complete || !sameOptionalTime(row.coverageStart, coverage) {
			result.Mismatches++
		}
	}
	if request.OrgID == "" {
		for group := range organizationGroups {
			if !instanceSeen[group] {
				result.Mismatches++
			}
		}
	}
	return nil
}

func (s *Store) verifyFeatureDailyAggregates(ctx context.Context, request BackfillRequest, result *BackfillResult) error {
	var detailFloor *time.Time
	if err := s.database.Pool.QueryRow(ctx, `SELECT detail_retention_floor FROM adoption_refresh_state WHERE id=1`).Scan(&detailFloor); err != nil {
		return err
	}
	rows, err := s.database.Pool.Query(ctx, `SELECT day,scope,org_id,feature,as_of,eligible_organizations,configured_organizations,using_organizations
		FROM adoption_feature_daily WHERE as_of IS NOT NULL AND day>=$1::date AND day<=$2::date AND rule_version=$3
		  AND ($4='' OR (scope='organization' AND org_id=$4)) ORDER BY scope,org_id,feature,day`, request.From, request.To, RuleVersion, request.OrgID)
	if err != nil {
		return err
	}
	type featureDailyRow struct {
		day, asOf             time.Time
		scope, orgID, feature string
		values                [3]int64
	}
	var stored []featureDailyRow
	for rows.Next() {
		var row featureDailyRow
		if err := rows.Scan(&row.day, &row.scope, &row.orgID, &row.feature, &row.asOf, &row.values[0], &row.values[1], &row.values[2]); err != nil {
			rows.Close()
			return err
		}
		stored = append(stored, row)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, row := range stored {
		if row.asOf.After(request.To) {
			continue
		}
		if row.scope == ScopeOrganization {
			if detailFloor != nil && row.day.Before(*detailFloor) {
				continue
			}
			used, err := expectedFeatureUse(ctx, s.database.Pool, row.orgID, row.feature, row.day, row.asOf)
			if err != nil {
				return err
			}
			expected := int64(0)
			if row.values[0] > 0 && used {
				expected = 1
			}
			if row.values[2] != expected {
				result.Mismatches++
			}
			continue
		}
		var eligible, configured, using int64
		if err := s.database.Pool.QueryRow(ctx, `SELECT COALESCE(sum(eligible_organizations),0),COALESCE(sum(configured_organizations),0),COALESCE(sum(using_organizations),0)
			FROM adoption_feature_daily WHERE scope='organization' AND day=$1::date AND feature=$2 AND as_of=$3 AND rule_version=$4`,
			row.day, row.feature, row.asOf, RuleVersion).Scan(&eligible, &configured, &using); err != nil {
			return err
		}
		if row.values != ([3]int64{eligible, configured, using}) {
			result.Mismatches++
		}
	}
	return nil
}

func expectedFeatureUse(ctx context.Context, q db.Querier, orgID, feature string, start, end time.Time) (bool, error) {
	var used bool
	err := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM adoption_activity_facts
		WHERE org_id=$1 AND feature=$2 AND occurred_at>=$3 AND occurred_at<$4)`, orgID, feature, start, end).Scan(&used)
	return used, err
}

func expectedAggregate(ctx context.Context, q db.Querier, scope, orgID string, start, end time.Time) ([4]int64, error) {
	var values [4]int64
	query := `SELECT
		count(DISTINCT actor_subject) FILTER (WHERE kind='user_activity'),
		count(*) FILTER (WHERE kind='login'),
		CASE WHEN count(*) FILTER (WHERE kind IN ('user_activity','managed_operation'))>0 THEN 1 ELSE 0 END,
		count(DISTINCT cluster_id) FILTER (WHERE kind='managed_operation' AND cluster_id IS NOT NULL AND cluster_id<>'')
		FROM adoption_activity_facts WHERE occurred_at>=$1 AND occurred_at<$2`
	args := []any{start, end}
	if scope == ScopeOrganization {
		query += " AND org_id=$3"
		args = append(args, orgID)
	} else {
		// Instance active organizations are resolved from same-window organization
		// rows by verifyRollingAggregates; fact-bearing orgs alone are insufficient.
		query = `WITH totals AS (
			SELECT count(DISTINCT actor_subject) FILTER (WHERE kind='user_activity') AS users,
				count(*) FILTER (WHERE kind='login') AS logins,
				count(DISTINCT cluster_id) FILTER (WHERE kind='managed_operation' AND cluster_id IS NOT NULL AND cluster_id<>'') AS clusters
			FROM adoption_activity_facts WHERE occurred_at>=$1 AND occurred_at<$2
		)
		SELECT totals.users,totals.logins,0,totals.clusters FROM totals`
	}
	err := q.QueryRow(ctx, query, args...).Scan(&values[0], &values[1], &values[2], &values[3])
	return values, err
}
