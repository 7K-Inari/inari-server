package adoption

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// PublishFeatureStates persists eligible, configured, and successful-use
// snapshots with two set-based statements rather than per-org/per-feature
// round trips. Eligibility/configuration are explicit caller inputs.
func (s *Store) PublishFeatureStates(ctx context.Context, asOf time.Time, states []FeatureState) error {
	asOf = asOf.UTC()
	if _, _, err := WindowBounds(asOf, Window24h); err != nil {
		return err
	}
	features := map[string]bool{FeatureDeployments: true, FeatureApprovals: true, FeatureFleetRollouts: true}
	seen := make(map[string]bool, len(states))
	orgIDs := make([]string, 0, len(states))
	featureNames := make([]string, 0, len(states))
	enabled := make([]bool, 0, len(states))
	configured := make([]bool, 0, len(states))
	for _, state := range states {
		if state.OrgID == "" || !features[state.Feature] {
			return fmt.Errorf("adoption: invalid feature state %+v", state)
		}
		key := state.OrgID + "\x00" + state.Feature
		if seen[key] {
			return fmt.Errorf("adoption: duplicate feature state for %s/%s", state.OrgID, state.Feature)
		}
		seen[key] = true
		orgIDs = append(orgIDs, state.OrgID)
		featureNames = append(featureNames, state.Feature)
		enabled = append(enabled, state.Enabled)
		configured = append(configured, state.Configured)
	}
	windowNames := []string{string(Window24h), string(Window7d), string(Window30d)}
	starts := []time.Time{asOf.Add(-24 * time.Hour), asOf.Add(-7 * 24 * time.Hour), asOf.Add(-30 * 24 * time.Hour)}
	return s.database.WithTx(ctx, func(tx pgx.Tx) error {
		var coverageStart, detailFloor *time.Time
		if err := tx.QueryRow(ctx, `SELECT coverage_start,detail_retention_floor FROM adoption_refresh_state WHERE id=1`).Scan(&coverageStart, &detailFloor); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `WITH input AS (
			SELECT * FROM unnest($1::text[],$2::text[],$3::boolean[],$4::boolean[]) AS v(org_id,feature,enabled,configured)
		), windows AS (
			SELECT * FROM unnest($5::text[],$6::timestamptz[]) AS v(window_key,start)
		), evaluated AS (
			SELECT input.*,windows.window_key,windows.start,
				CASE WHEN input.enabled THEN EXISTS(SELECT 1 FROM adoption_activity_buckets b
					WHERE b.org_id=input.org_id AND b.feature=input.feature AND b.bucket_start>=windows.start AND b.bucket_start<$7)
				ELSE FALSE END AS used
			FROM input CROSS JOIN windows
		)
		INSERT INTO adoption_feature_rolling
			(scope,org_id,window_key,feature,as_of,rule_version,eligible_organizations,configured_organizations,using_organizations,complete,coverage_start)
		SELECT 'organization',org_id,window_key,feature,$7,$8,
			CASE WHEN enabled THEN 1 ELSE 0 END,
			CASE WHEN enabled AND configured THEN 1 ELSE 0 END,
			CASE WHEN enabled AND used THEN 1 ELSE 0 END,
			$9::timestamptz IS NOT NULL AND $9::timestamptz<=start
				AND ($10::timestamptz IS NULL OR start>=$10::timestamptz),$9::timestamptz
		FROM evaluated
		ON CONFLICT (scope,org_id,window_key,feature,as_of,rule_version) DO UPDATE SET
			eligible_organizations=EXCLUDED.eligible_organizations,configured_organizations=EXCLUDED.configured_organizations,
			using_organizations=EXCLUDED.using_organizations,complete=EXCLUDED.complete,coverage_start=EXCLUDED.coverage_start`,
			orgIDs, featureNames, enabled, configured, windowNames, starts, asOf, RuleVersion, coverageStart, detailFloor); err != nil {
			return fmt.Errorf("adoption: publish organization feature snapshots: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO adoption_feature_rolling
			(scope,org_id,window_key,feature,as_of,rule_version,eligible_organizations,configured_organizations,using_organizations,complete,coverage_start)
		SELECT 'instance','',window_key,feature,as_of,rule_version,
			COALESCE(sum(eligible_organizations),0),COALESCE(sum(configured_organizations),0),COALESCE(sum(using_organizations),0),
			bool_and(complete),max(coverage_start)
		FROM adoption_feature_rolling WHERE scope='organization' AND as_of=$1 AND rule_version=$2
		GROUP BY window_key,feature,as_of,rule_version
		ON CONFLICT (scope,org_id,window_key,feature,as_of,rule_version) DO UPDATE SET
			eligible_organizations=EXCLUDED.eligible_organizations,configured_organizations=EXCLUDED.configured_organizations,
			using_organizations=EXCLUDED.using_organizations,complete=EXCLUDED.complete,coverage_start=EXCLUDED.coverage_start`, asOf, RuleVersion); err != nil {
			return fmt.Errorf("adoption: publish instance feature snapshots: %w", err)
		}
		return nil
	})
}

func (s *Store) FeatureSnapshot(ctx context.Context, scope, orgID, feature string, window Window, asOf time.Time) (FeatureAggregate, error) {
	var aggregate FeatureAggregate
	err := s.database.Pool.QueryRow(ctx, `SELECT eligible_organizations,configured_organizations,using_organizations,complete,coverage_start
		FROM adoption_feature_rolling
		WHERE scope=$1 AND org_id=$2 AND window_key=$3 AND feature=$4 AND as_of=$5 AND rule_version=$6`,
		scope, orgID, string(window), feature, asOf.UTC(), RuleVersion).
		Scan(&aggregate.EligibleOrganizations, &aggregate.ConfiguredOrganizations, &aggregate.UsingOrganizations,
			&aggregate.Complete, &aggregate.CoverageStart)
	if err != nil {
		return FeatureAggregate{}, fmt.Errorf("adoption: read feature snapshot: %w", err)
	}
	return aggregate, nil
}

func (s *Store) CurrentClusters(ctx context.Context, scope, orgID string, window Window, observedAt time.Time) (ClusterCurrentState, error) {
	duration, err := window.Duration()
	if err != nil {
		return ClusterCurrentState{}, err
	}
	if scope != ScopeOrganization && scope != ScopeInstance {
		return ClusterCurrentState{}, fmt.Errorf("adoption: invalid current-state scope %q", scope)
	}
	observedAt = observedAt.UTC()
	state := ClusterCurrentState{ObservedAt: observedAt}
	err = s.database.Pool.QueryRow(ctx, `WITH registered AS (
		SELECT c.id,c.last_seen_at FROM clusters c
		WHERE c.connected_at IS NOT NULL AND c.state <> 'decommissioned'
		  AND ($1 = 'instance' OR c.org_id = $2)
	)
	SELECT count(*),
		count(*) FILTER (WHERE EXISTS(SELECT 1 FROM agent_sessions a WHERE a.cluster_id=registered.id AND a.expires_at > $3)),
		count(*) FILTER (WHERE last_seen_at >= $4 AND last_seen_at < $3)
	FROM registered`, scope, orgID, observedAt, observedAt.Add(-duration)).
		Scan(&state.Registered, &state.CurrentlyConnected, &state.RecentlyActive)
	if err != nil {
		return ClusterCurrentState{}, fmt.Errorf("adoption: read current cluster state: %w", err)
	}
	return state, nil
}
