package rice

import (
	"context"
	"fmt"

	"github.com/7K-Inari/inari-server/internal/adoption"
)

type AdoptionReachService interface {
	EvaluateReach(ctx context.Context, ownerScope, orgID, population string, window adoption.Window) (adoption.ReachEvaluation, error)
}

type AdoptionReachEvaluator struct{ Service AdoptionReachService }

func (a AdoptionReachEvaluator) EvaluateReach(ctx context.Context, ownerScope, orgID, population string, window adoption.Window) (ReachEvaluation, error) {
	if a.Service == nil {
		return ReachEvaluation{}, ErrReachUnavailable
	}
	evaluation, err := a.Service.EvaluateReach(ctx, ownerScope, orgID, population, window)
	if err != nil {
		return ReachEvaluation{}, fmt.Errorf("%w: %v", ErrReachUnavailable, err)
	}
	return ReachEvaluation{Value: evaluation.Value, WindowStart: evaluation.WindowStart, WindowEnd: evaluation.WindowEnd,
		SourceQueryVersion: evaluation.SourceQueryVersion, AggregateAsOf: evaluation.AggregateAsOf, RuleVersion: evaluation.RuleVersion}, nil
}
