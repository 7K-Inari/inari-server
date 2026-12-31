// Package retention owns bounded, non-outbox retention policies and scheduling.
package retention

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/leaderlease"
)

const leaseName = "retention-non-outbox"

// AuditPolicy is explicitly operator-owned. No audit pruning runs when nil.
type AuditPolicy struct {
	HotRetention     time.Duration
	ArchiveRetention time.Duration
}

// ScheduleConfig controls bounded non-outbox retention passes.
type ScheduleConfig struct {
	Interval         time.Duration
	Jitter           time.Duration
	Batch            int
	MaxBatchesPerRun int
	ReplayHorizon    time.Duration
	NotificationAge  time.Duration
	Audit            *AuditPolicy
}

// DefaultScheduleConfig returns the development policy; production supplies every horizon explicitly.
func DefaultScheduleConfig() ScheduleConfig {
	return ScheduleConfig{
		Interval: 15 * time.Minute, Batch: 100, MaxBatchesPerRun: 4,
		ReplayHorizon: 30 * 24 * time.Hour, NotificationAge: 30 * 24 * time.Hour,
	}
}

func (c ScheduleConfig) withDefaults() ScheduleConfig {
	if c.Interval == 0 {
		c.Interval = 15 * time.Minute
	}
	if c.Batch == 0 {
		c.Batch = 100
	}
	if c.MaxBatchesPerRun == 0 {
		c.MaxBatchesPerRun = 4
	}
	return c
}

// Validate rejects unbounded or inconsistent policies.
func (c ScheduleConfig) Validate() error {
	if c.Interval <= 0 {
		return errors.New("retention: interval must be positive")
	}
	if c.Jitter < 0 || c.Jitter > c.Interval {
		return errors.New("retention: jitter must be between zero and interval")
	}
	if c.Batch <= 0 || c.Batch > 500 {
		return errors.New("retention: batch must be between 1 and 500")
	}
	if c.MaxBatchesPerRun <= 0 {
		return errors.New("retention: MaxBatchesPerRun must be positive")
	}
	if c.ReplayHorizon <= 0 || c.NotificationAge <= 0 {
		return errors.New("retention: replay and notification horizons are required")
	}
	if c.Audit != nil {
		if c.Audit.HotRetention <= 0 || c.Audit.ArchiveRetention <= 0 {
			return errors.New("retention: audit hot and archive horizons are required")
		}
		if c.Audit.ArchiveRetention < c.ReplayHorizon {
			return errors.New("retention: audit archive horizon must cover the replay horizon")
		}
	}
	return nil
}

// NotificationRetention prunes only terminal notification deliveries.
type NotificationRetention interface {
	PruneDeliveries(context.Context, db.Querier, time.Time, int) (int, error)
}

// VerificationRetention prunes expired evidence and policy-bounded terminal runs.
type VerificationRetention interface {
	PruneHistory(context.Context, db.Querier, time.Time, int) (int, error)
}

// AuditRetention archives hot rows and prunes old archive rows in bounded batches.
type AuditRetention interface {
	PruneAuditRetention(context.Context, *db.DB, time.Time, time.Time, int) (int, error)
}

// AdoptionRetention prunes the product-analytics projection without changing audit policy.
type AdoptionRetention interface {
	PruneAdoptionRetention(context.Context, time.Time, int) (int, error)
}

// KeycloakIntentRetention prunes only completed lifecycle intents.
type KeycloakIntentRetention interface {
	PruneCompletedIntents(context.Context, db.Querier, time.Time, int) (int, error)
}

// Dependencies are the narrow non-outbox stores and leader lease.
type Dependencies struct {
	Database      *db.DB
	Leaser        leaderlease.Leaser
	Logger        *slog.Logger
	Notifications NotificationRetention
	Verification  VerificationRetention
	Audit         AuditRetention
	Adoption      AdoptionRetention
	Intents       KeycloakIntentRetention
}

// ClassResult reports bounded work for one retention class.
type ClassResult struct {
	Processed int
	Batches   int
}

// Result reports one non-outbox retention pass.
type Result struct {
	Notifications ClassResult
	Verification  ClassResult
	Audit         ClassResult
	Adoption      ClassResult
	Intents       ClassResult
}

// Runner owns non-outbox retention scheduling. It never prunes the outbox.
type Runner struct {
	cfg  ScheduleConfig
	deps Dependencies
}

// NewRunner validates dependencies without performing I/O.
func NewRunner(cfg ScheduleConfig, deps Dependencies) (*Runner, error) {
	cfg = cfg.withDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if deps.Database == nil || deps.Leaser == nil || deps.Notifications == nil || deps.Verification == nil || deps.Intents == nil {
		return nil, errors.New("retention: database, leaser, notifications, verification, and intent stores are required")
	}
	if cfg.Audit != nil && deps.Audit == nil {
		return nil, errors.New("retention: audit store is required when audit policy is configured")
	}
	return &Runner{cfg: cfg, deps: deps}, nil
}

// RunOnce executes one bounded pass without acquiring leadership.
func (r *Runner) RunOnce(ctx context.Context) (Result, error) {
	var result Result
	var errs []error
	now := time.Now()
	result.Notifications = r.runClass("notifications", func(batch int) (int, error) {
		return r.deps.Notifications.PruneDeliveries(ctx, r.deps.Database.Pool, now.Add(-r.cfg.NotificationAge), batch)
	}, &errs)
	result.Verification = r.runClass("verification", func(batch int) (int, error) {
		return r.deps.Verification.PruneHistory(ctx, r.deps.Database.Pool, now, batch)
	}, &errs)
	if r.cfg.Audit != nil {
		result.Audit = r.runClass("audit", func(batch int) (int, error) {
			return r.deps.Audit.PruneAuditRetention(ctx, r.deps.Database, now.Add(-r.cfg.Audit.HotRetention), now.Add(-r.cfg.Audit.ArchiveRetention), batch)
		}, &errs)
	}
	if r.deps.Adoption != nil {
		result.Adoption = r.runClass("adoption", func(batch int) (int, error) {
			return r.deps.Adoption.PruneAdoptionRetention(ctx, now, batch)
		}, &errs)
	}
	result.Intents = r.runClass("intents", func(batch int) (int, error) {
		return r.deps.Intents.PruneCompletedIntents(ctx, r.deps.Database.Pool, now.Add(-r.cfg.ReplayHorizon), batch)
	}, &errs)
	return result, errors.Join(errs...)
}

func (r *Runner) runClass(name string, prune func(int) (int, error), errs *[]error) ClassResult {
	var result ClassResult
	for result.Batches < r.cfg.MaxBatchesPerRun {
		result.Batches++
		n, err := prune(r.cfg.Batch)
		result.Processed += n
		if err != nil {
			*errs = append(*errs, fmt.Errorf("retention: %s: %w", name, err))
			return result
		}
		if n < r.cfg.Batch {
			return result
		}
	}
	return result
}
