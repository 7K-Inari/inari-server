package retention

import (
	"context"
	"log/slog"
	"math/rand"
	"time"

	"github.com/7K-Inari/inari-server/internal/leaderlease"
)

// Run runs the recovery-owned leader-leased schedule until context cancellation.
func (r *Runner) Run(ctx context.Context) {
	logger := r.deps.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if r.deps.Leaser == nil {
		logger.Error("retention: leader lease is not configured")
		return
	}
	leaderlease.Run(ctx, r.deps.Leaser, leaseName, r.runLoop, logger)
}

func (r *Runner) runLoop(ctx context.Context) {
	logger := r.deps.Logger
	if logger == nil {
		logger = slog.Default()
	}
	r.runAndLog(ctx, logger)
	for {
		delay := r.cfg.Interval
		if r.cfg.Jitter > 0 {
			delay += time.Duration(rand.Float64() * float64(r.cfg.Jitter))
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return
		case <-timer.C:
			r.runAndLog(ctx, logger)
		}
	}
}

func (r *Runner) runAndLog(ctx context.Context, logger *slog.Logger) {
	result, err := r.RunOnce(ctx)
	if err != nil {
		logger.Error("retention pass failed", "error", err, "result", result)
	}
}
