package retention

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/leaderlease"
)

type testLease struct {
	done chan struct{}
	once sync.Once
}

func (l *testLease) Done() <-chan struct{} { return l.done }
func (l *testLease) Err() error            { return nil }
func (l *testLease) Release(context.Context) error {
	l.once.Do(func() { close(l.done) })
	return nil
}

type testLeaser struct{}

func (testLeaser) Acquire(context.Context, string) (leaderlease.Lease, error) {
	return &testLease{done: make(chan struct{})}, nil
}

type countingPruner struct{ calls atomic.Int64 }

func (p *countingPruner) PruneDeliveries(context.Context, db.Querier, time.Time, int) (int, error) {
	p.calls.Add(1)
	return 0, nil
}
func (p *countingPruner) PruneHistory(context.Context, db.Querier, time.Time, int) (int, error) {
	return 0, nil
}
func (p *countingPruner) PruneCompletedIntents(context.Context, db.Querier, time.Time, int) (int, error) {
	return 0, nil
}

func TestRunUsesRecoveryOwnedSchedule(t *testing.T) {
	pruner := &countingPruner{}
	cfg := DefaultScheduleConfig()
	cfg.Interval = 10 * time.Millisecond
	runner, err := NewRunner(cfg, Dependencies{
		Database: &db.DB{}, Leaser: testLeaser{}, Notifications: pruner, Verification: pruner, Intents: pruner,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runner.Run(ctx)
		close(done)
	}()
	deadline := time.Now().Add(time.Second)
	for pruner.calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not stop after cancellation")
	}
	if got := pruner.calls.Load(); got < 2 {
		t.Fatalf("scheduled calls = %d, want initial plus interval pass", got)
	}
}
