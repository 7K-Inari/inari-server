package semantic

import (
	"context"

	"github.com/7K-Inari/inari-server/internal/authz"
)

// StaticSemanticAuthorizer is a test-only ModelV2 authorizer with one fixed
// decision for every candidate. It lets integration fixtures exercise the
// production semantic composition without a legacy role resolver.
type StaticSemanticAuthorizer struct {
	Allow bool
}

func (a StaticSemanticAuthorizer) Check(context.Context, authz.CheckRequest) (bool, error) {
	return a.Allow, nil
}

func (a StaticSemanticAuthorizer) BatchCheck(_ context.Context, request authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
	decisions := make([]authz.BatchCheckDecision, 0, len(request.Candidates))
	for _, candidate := range request.Candidates {
		decisions = append(decisions, authz.BatchCheckDecision{Resource: candidate, Allowed: a.Allow})
	}
	return decisions, nil
}
