package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/7K-Inari/inari-server/internal/authzrebuild"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/metrics"
)

type authorizationRebuilder interface {
	RebuildAndVerify(context.Context) (authzrebuild.Report, error)
}

// runInitialAuthorization keeps the process alive but not ready until the full
// authorization projection has converged and verified. Writers start once.
func runInitialAuthorization(
	ctx context.Context,
	gate *httpserver.InitialReconciliationGate,
	rebuilder authorizationRebuilder,
	retryInterval time.Duration,
	log *slog.Logger,
	onReady func(),
	before ...func(context.Context) error,
) {
	go func() {
		for {
			err := gate.RunInitial(ctx, func(ctx context.Context) error {
				started := time.Now()
				for _, check := range before {
					if err := check(ctx); err != nil {
						metrics.ObserveAuthorizationRebuild(ctx, "rebuild", time.Since(started), err)
						return err
					}
				}
				_, err := rebuilder.RebuildAndVerify(ctx)
				metrics.ObserveAuthorizationRebuild(ctx, "rebuild", time.Since(started), err)
				return err
			})
			if err == nil {
				onReady()
				return
			}
			if ctx.Err() != nil {
				return
			}
			log.Warn("initial authorization reconciliation failed", "error", err)
			timer := time.NewTimer(retryInterval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}()
}
