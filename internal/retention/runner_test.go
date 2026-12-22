package retention

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/db"
)

type fakePruner struct {
	calls  int
	series []int
	err    error
}

func (f *fakePruner) next() (int, error) {
	f.calls++
	if f.err != nil {
		return 0, f.err
	}
	if len(f.series) == 0 {
		return 0, nil
	}
	n := f.series[0]
	f.series = f.series[1:]
	return n, nil
}
func (f *fakePruner) PruneDeliveries(context.Context, db.Querier, time.Time, int) (int, error) {
	return f.next()
}
func (f *fakePruner) PruneHistory(context.Context, db.Querier, time.Time, int) (int, error) {
	return f.next()
}
func (f *fakePruner) PruneAuditRetention(context.Context, *db.DB, time.Time, time.Time, int) (int, error) {
	return f.next()
}
func (f *fakePruner) PruneCompletedIntents(context.Context, db.Querier, time.Time, int) (int, error) {
	return f.next()
}

func TestRunOnceBoundsEveryClass(t *testing.T) {
	notifications := &fakePruner{series: []int{100, 100, 0}}
	verification := &fakePruner{series: []int{100, 0}}
	auditStore := &fakePruner{series: []int{100, 100, 100, 100, 100}}
	intents := &fakePruner{series: []int{0}}
	cfg := DefaultScheduleConfig()
	cfg.Audit = &AuditPolicy{HotRetention: 24 * time.Hour, ArchiveRetention: 30 * 24 * time.Hour}
	runner, err := NewRunner(cfg, Dependencies{Database: &db.DB{}, Leaser: testLeaser{}, Notifications: notifications, Verification: verification, Audit: auditStore, Intents: intents})
	if err != nil {
		t.Fatal(err)
	}
	result, err := runner.RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.Notifications.Processed != 200 || result.Verification.Processed != 100 || result.Audit.Processed != 400 || result.Intents.Processed != 0 {
		t.Fatalf("result = %+v", result)
	}
	if result.Notifications.Batches != 3 || result.Verification.Batches != 2 || result.Audit.Batches != 4 || result.Intents.Batches != 1 {
		t.Fatalf("batches = %+v", result)
	}
}

func TestRunOnceSkipsNilAuditAndJoinsErrors(t *testing.T) {
	notifications := &fakePruner{err: errors.New("notification failed")}
	verification := &fakePruner{series: []int{3, 0}}
	intents := &fakePruner{series: []int{2, 0}}
	runner, err := NewRunner(DefaultScheduleConfig(), Dependencies{Database: &db.DB{}, Leaser: testLeaser{}, Notifications: notifications, Verification: verification, Intents: intents})
	if err != nil {
		t.Fatal(err)
	}
	result, err := runner.RunOnce(context.Background())
	if err == nil {
		t.Fatal("expected class error")
	}
	if result.Notifications.Processed != 0 || result.Verification.Processed != 3 || result.Intents.Processed != 2 || result.Audit.Processed != 0 {
		t.Fatalf("partial result = %+v", result)
	}
}

func TestScheduleConfigValidate(t *testing.T) {
	valid := DefaultScheduleConfig()
	for _, mutate := range []func(*ScheduleConfig){
		func(c *ScheduleConfig) { c.Interval = -1 },
		func(c *ScheduleConfig) { c.Jitter = -1 },
		func(c *ScheduleConfig) { c.Jitter = c.Interval + 1 },
		func(c *ScheduleConfig) { c.Batch = -1 },
		func(c *ScheduleConfig) { c.Batch = 501 },
		func(c *ScheduleConfig) { c.MaxBatchesPerRun = -1 },
		func(c *ScheduleConfig) { c.ReplayHorizon = 0 },
		func(c *ScheduleConfig) { c.NotificationAge = 0 },
		func(c *ScheduleConfig) { c.Audit = &AuditPolicy{HotRetention: 0, ArchiveRetention: 1} },
		func(c *ScheduleConfig) { c.Audit = &AuditPolicy{HotRetention: 1, ArchiveRetention: 0} },
		func(c *ScheduleConfig) { c.Audit = &AuditPolicy{HotRetention: time.Hour, ArchiveRetention: time.Hour} },
	} {
		cfg := valid
		mutate(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected invalid config: %+v", cfg)
		}
	}
	cfg := valid
	cfg.Audit = &AuditPolicy{HotRetention: time.Hour, ArchiveRetention: 30 * 24 * time.Hour}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestNewRunnerRequiresDependencies(t *testing.T) {
	if _, err := NewRunner(DefaultScheduleConfig(), Dependencies{}); err == nil {
		t.Fatal("expected missing dependency error")
	}
	pruner := &fakePruner{}
	deps := Dependencies{Database: &db.DB{}, Notifications: pruner, Verification: pruner, Intents: pruner}
	if _, err := NewRunner(DefaultScheduleConfig(), deps); err == nil {
		t.Fatal("expected nil leader lease to be rejected")
	}
	deps.Leaser = testLeaser{}
	if _, err := NewRunner(DefaultScheduleConfig(), deps); err != nil {
		t.Fatalf("complete dependencies rejected: %v", err)
	}
}
