package adoption

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// PublishFeatureStates persists eligible, configured, and successful-use
// snapshots independently. Eligibility is supplied by the plan evaluator;
// successful use always comes from canonical event-time buckets.
func (s *Store) PublishFeatureStates(ctx context.Context, asOf time.Time, states []FeatureState) error {
	asOf = asOf.UTC()
	if _, _, err := WindowBounds(asOf, Window24h); err != nil {
		return err
	}
	features := map[string]bool{FeatureDeployments: true, FeatureApprovals: true, FeatureFleetRollouts: true}
	seen := make(map[string]bool, len(states))
	for _, state := range states {
		if state.OrgID == "" || !features[state.Feature] {
			return fmt.Errorf("adoption: invalid feature state %+v", state)
		}
		key := state.OrgID + "\x00" + state.Feature
		if seen[key] {
			return fmt.Errorf("adoption: duplicate feature state for %s/%s", state.OrgID, state.Feature)
		}
		seen[key] = true
	}
	return s.database.WithTx(ctx, func(tx pgx.Tx) error {
		for _, window := range []Window{Window24h, Window7d, Window30d} {
			duration, _ := window.Duration()
			start := asOf.Add(-duration)
			for _, state := range states {
				var used bool
				if state.Enabled {
					if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM adoption_activity_buckets
						WHERE org_id=$1 AND feature=$2 AND bucket_start >= $3 AND bucket_start < $4)`,
						state.OrgID, state.Feature, start, asOf).Scan(&used); err != nil {
						return fmt.Errorf("adoption: evaluate %s/%s use: %w", state.OrgID, state.Feature, err)
					}
				}
				eligible, configured, using := int64(0), int64(0), int64(0)
				if state.Enabled {
					eligible = 1
					if state.Configured {
						configured = 1
					}
					if used {
						using = 1
					}
				}
				if _, err := tx.Exec(ctx, `INSERT INTO adoption_feature_rolling
					(scope,org_id,window_key,feature,as_of,rule_version,eligible_organizations,configured_organizations,using_organizations)
					VALUES ('organization',$1,$2,$3,$4,$5,$6,$7,$8)
					ON CONFLICT (scope,org_id,window_key,feature,as_of,rule_version) DO UPDATE SET
						eligible_organizations=EXCLUDED.eligible_organizations,
						configured_organizations=EXCLUDED.configured_organizations,
						using_organizations=EXCLUDED.using_organizations`,
					state.OrgID, string(window), state.Feature, asOf, RuleVersion, eligible, configured, using); err != nil {
					return fmt.Errorf("adoption: publish organization feature snapshot: %w", err)
				}
			}
			for feature := range features {
				if _, err := tx.Exec(ctx, `INSERT INTO adoption_feature_rolling
					(scope,org_id,window_key,feature,as_of,rule_version,eligible_organizations,configured_organizations,using_organizations)
					SELECT 'instance','',$1,$2,$3,$4,
						COALESCE(sum(eligible_organizations),0),COALESCE(sum(configured_organizations),0),COALESCE(sum(using_organizations),0)
					FROM adoption_feature_rolling
					WHERE scope='organization' AND window_key=$1 AND feature=$2 AND as_of=$3 AND rule_version=$4
					ON CONFLICT (scope,org_id,window_key,feature,as_of,rule_version) DO UPDATE SET
						eligible_organizations=EXCLUDED.eligible_organizations,
						configured_organizations=EXCLUDED.configured_organizations,
						using_organizations=EXCLUDED.using_organizations`,
					string(window), feature, asOf, RuleVersion); err != nil {
					return fmt.Errorf("adoption: publish instance feature snapshot: %w", err)
				}
			}
		}
		return nil
	})
}

func (s *Store) FeatureSnapshot(ctx context.Context, scope, orgID, feature string, window Window, asOf time.Time) (FeatureAggregate, error) {
	var aggregate FeatureAggregate
	err := s.database.Pool.QueryRow(ctx, `SELECT eligible_organizations,configured_organizations,using_organizations
		FROM adoption_feature_rolling
		WHERE scope=$1 AND org_id=$2 AND window_key=$3 AND feature=$4 AND as_of=$5 AND rule_version=$6`,
		scope, orgID, string(window), feature, asOf.UTC(), RuleVersion).
		Scan(&aggregate.EligibleOrganizations, &aggregate.ConfiguredOrganizations, &aggregate.UsingOrganizations)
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
		count(*) FILTER (WHERE last_seen_at >= $4 AND last_seen_at <= $3)
	FROM registered`, scope, orgID, observedAt, observedAt.Add(-duration)).
		Scan(&state.Registered, &state.CurrentlyConnected, &state.RecentlyActive)
	if err != nil {
		return ClusterCurrentState{}, fmt.Errorf("adoption: read current cluster state: %w", err)
	}
	return state, nil
}
