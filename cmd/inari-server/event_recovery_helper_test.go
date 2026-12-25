//go:build integration

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/config"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/metrics"
	"github.com/7K-Inari/inari-server/test/load/agentfleet"
)

const (
	eventRecoveryHelperModeEnv = agentfleet.EventRecoveryHelperModeEnv
	eventRecoveryTargetEnv     = agentfleet.EventRecoveryTargetEnv
	eventRecoveryMarkerEnv     = agentfleet.EventRecoveryMarkerEnv
	eventRecoveryHelperMode    = agentfleet.EventRecoveryHelperMode
)

type eventRecoveryVictimMarker struct {
	EventID        int64     `json:"eventId"`
	ClaimToken     string    `json:"claimToken"`
	Attempts       int       `json:"attempts"`
	LeaseExpiresAt time.Time `json:"leaseExpiresAt"`
}

// TestEventRecoveryVictimHelper exists only in the integration test binary. The
// helper is selected explicitly by the controller and never by production main.
func TestEventRecoveryVictimHelper(t *testing.T) {
	if os.Getenv(eventRecoveryHelperModeEnv) != eventRecoveryHelperMode {
		// This is an explicit no-op selection guard, not recovery evidence.
		// TestEventRecoveryProcessLossCommittedChangeEvidence proves selection.
		return
	}
	ctx := context.Background()
	target, err := strconv.ParseInt(os.Getenv(eventRecoveryTargetEnv), 10, 64)
	if err != nil || target <= 0 {
		t.Fatalf("invalid recovery target %q", os.Getenv(eventRecoveryTargetEnv))
	}
	markerPath := os.Getenv(eventRecoveryMarkerEnv)
	if markerPath == "" {
		t.Fatal("recovery marker path is required")
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	database, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	fga, err := authz.OpenExistingOpenFGAStore(ctx, cfg.OpenFGAAPIURL, cfg.OpenFGAStoreName)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := selectEventRecoveryCanonicalHandler(fga)
	if err != nil {
		t.Fatal(err)
	}
	worker, err := audit.NewWorker(ctx, database, cfg.OutboxPollInterval,
		[]audit.NamedHandler{canonical},
		audit.WithWorkerBatch(cfg.OutboxWorkerBatch),
		audit.WithWorkerLease(cfg.OutboxClaimLease),
		audit.WithWorkerListener(cfg.OutboxListenerEnabled),
		audit.WithWorkerRetryBounds(cfg.OutboxRetryMin, cfg.OutboxRetryMax),
		audit.WithWorkerMetrics(metrics.OutboxMetrics{}),
		audit.WithBeforeOutcome(func(claim audit.Claim) error {
			if claim.Event.ID != target {
				return nil
			}
			file, err := os.OpenFile(markerPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				return err
			}
			marker := eventRecoveryVictimMarker{
				EventID: claim.Event.ID, ClaimToken: claim.Token,
				Attempts: claim.Attempts, LeaseExpiresAt: claim.LeaseExpiresAt,
			}
			if err := json.NewEncoder(file).Encode(marker); err != nil {
				_ = file.Close()
				return err
			}
			if err := file.Sync(); err != nil {
				_ = file.Close()
				return err
			}
			if err := file.Close(); err != nil {
				return err
			}
			select {}
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := worker.DeliverOnce(ctx); err != nil {
		t.Fatal(err)
	}
}

func selectEventRecoveryCanonicalHandler(store authz.Store) (audit.NamedHandler, error) {
	for _, handler := range buildOutboxHandlers(outboxHandlerDeps{fga: store}) {
		if handler.Name() == agentfleet.EventRecoveryHandler {
			return handler, nil
		}
	}
	return audit.NamedHandler{}, errors.New("canonical authz-tuple-writer handler is not registered")
}
