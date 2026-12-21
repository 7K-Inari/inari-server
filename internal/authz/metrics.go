package authz

import (
	"context"
	"time"
)

// ReconciliationMetrics receives bounded sync outcomes without resource identifiers.
type ReconciliationMetrics interface {
	Reconciliation(ctx context.Context, sync string, duration time.Duration, err error)
}

func observeReconciliation(ctx context.Context, metrics ReconciliationMetrics, sync string, started time.Time, err error) {
	if metrics != nil {
		metrics.Reconciliation(ctx, sync, time.Since(started), err)
	}
}

func (s *OrgRoleSync) WithReconciliationMetrics(metrics ReconciliationMetrics) *OrgRoleSync {
	s.metrics = metrics
	return s
}
func (s *OrgRoleSync) syncOnceObserved(ctx context.Context) error {
	started := time.Now()
	err := s.SyncOnce(ctx)
	observeReconciliation(ctx, s.metrics, "role", started, err)
	return err
}

func (s *OrgTeamSync) WithReconciliationMetrics(metrics ReconciliationMetrics) *OrgTeamSync {
	s.metrics = metrics
	return s
}
func (s *OrgTeamSync) syncOnceObserved(ctx context.Context) error {
	started := time.Now()
	err := s.SyncOnce(ctx)
	observeReconciliation(ctx, s.metrics, "team", started, err)
	return err
}

func (s *PlatformGroupSync) WithReconciliationMetrics(metrics ReconciliationMetrics) *PlatformGroupSync {
	s.metrics = metrics
	return s
}
func (s *PlatformGroupSync) syncOnceObserved(ctx context.Context) error {
	started := time.Now()
	err := s.SyncOnce(ctx)
	observeReconciliation(ctx, s.metrics, "platform", started, err)
	return err
}
