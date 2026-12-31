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
		for _, organization := range organizations {
			var deploymentConfigured, approvalsConfigured, fleetConfigured bool
			if err := s.store.database.Pool.QueryRow(ctx, `SELECT
				EXISTS(SELECT 1 FROM tenant_git_repos WHERE org_id=$1),
				EXISTS(SELECT 1 FROM approval_config WHERE org_id=$1),
				EXISTS(SELECT 1 FROM cluster_sets WHERE org_id=$1)`, organization.ID).
				Scan(&deploymentConfigured, &approvalsConfigured, &fleetConfigured); err != nil {
				return nil, fmt.Errorf("adoption: read feature configuration: %w", err)
			}
			evaluation, err := s.limits.Evaluate(ctx, organization.ID)
			if err != nil {
				return nil, fmt.Errorf("adoption: evaluate feature eligibility: %w", err)
			}
			states = append(states,
				FeatureState{OrgID: organization.ID, Feature: FeatureDeployments, Enabled: true, Configured: deploymentConfigured},
				FeatureState{OrgID: organization.ID, Feature: FeatureApprovals, Enabled: evaluation.FeatureEnabled(planlimits.GateApprovals), Configured: approvalsConfigured},
				FeatureState{OrgID: organization.ID, Feature: FeatureFleetRollouts, Enabled: evaluation.FeatureEnabled(planlimits.GateFleetRollouts), Configured: fleetConfigured},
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
