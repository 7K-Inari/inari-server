package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/7K-Inari/inari-server/internal/tenancy"
)

// runKeycloakIntentReconciliation resumes durable external side effects with bounded batches.
func runKeycloakIntentReconciliation(ctx context.Context, svc *tenancy.Service, owner string, interval time.Duration, log *slog.Logger) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if _, err := svc.ReconcileKeycloakIntents(ctx, owner, 30*time.Second); err != nil && ctx.Err() == nil {
			log.Warn("keycloak intent reconciliation failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
