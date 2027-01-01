package adoption

import (
	"context"
	"fmt"

	"github.com/7K-Inari/inari-server/internal/planlimits"
)

func (s *Service) FeatureStates(ctx context.Context) ([]FeatureState, error) {
	if s.limits == nil {
		return nil, fmt.Errorf("adoption: plan limits evaluator is required")
	}
	states := []FeatureState{}
	after := ""
	for {
		organizations, next, err := s.store.ListOrganizations(ctx, after, 100)
		if err != nil {
			return nil, err
		}
		ids := make([]string, 0, len(organizations))
		for _, organization := range organizations {
			ids = append(ids, organization.ID)
		}
		configurations := map[string][3]bool{}
		if len(ids) > 0 {
			rows, err := s.store.database.Pool.Query(ctx, `SELECT o.id,
				EXISTS(SELECT 1 FROM tenant_git_repos r WHERE r.org_id=o.id),
				EXISTS(SELECT 1 FROM approval_config a WHERE a.org_id=o.id),
				EXISTS(SELECT 1 FROM cluster_sets c WHERE c.org_id=o.id)
				FROM organizations o WHERE o.id=ANY($1)`, ids)
			if err != nil {
				return nil, fmt.Errorf("adoption: batch feature configuration: %w", err)
			}
			for rows.Next() {
				var id string
				var config [3]bool
				if err := rows.Scan(&id, &config[0], &config[1], &config[2]); err != nil {
					rows.Close()
					return nil, err
				}
				configurations[id] = config
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return nil, err
			}
		}
		for _, organization := range organizations {
			config := configurations[organization.ID]
			evaluation, err := s.limits.Evaluate(ctx, organization.ID)
			if err != nil {
				return nil, fmt.Errorf("adoption: evaluate feature eligibility: %w", err)
			}
			states = append(states,
				FeatureState{OrgID: organization.ID, Feature: FeatureDeployments, Enabled: true, Configured: config[0]},
				FeatureState{OrgID: organization.ID, Feature: FeatureApprovals, Enabled: evaluation.FeatureEnabled(planlimits.GateApprovals), Configured: config[1]},
				FeatureState{OrgID: organization.ID, Feature: FeatureFleetRollouts, Enabled: evaluation.FeatureEnabled(planlimits.GateFleetRollouts), Configured: config[2]},
			)
		}
		if next == "" {
			return states, nil
		}
		if next == after {
			return nil, fmt.Errorf("adoption: organization cursor repeated")
		}
		after = next
		if len(states) > 30000 {
			return nil, fmt.Errorf("adoption: feature state limit exceeded")
		}
	}
}
