package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/7K-Inari/inari-server/internal/authzrebuild"
	"github.com/7K-Inari/inari-server/internal/httpserver"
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
) {
	go func() {
		for {
			err := gate.RunInitial(ctx, func(ctx context.Context) error {
				_, err := rebuilder.RebuildAndVerify(ctx)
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
