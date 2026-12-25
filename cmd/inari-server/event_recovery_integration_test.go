//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/config"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/metrics"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/types"
	"github.com/7K-Inari/inari-server/test/load/agentfleet"
)

// TestEventRecoveryProcessLossCommittedChangeEvidence proves a real handler
// effect followed by SIGKILL, natural claim expiry and an uninstrumented fresh
// worker. It never rewrites a lease and captures claim history through CDC.
func TestEventRecoveryProcessLossCommittedChangeEvidence(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("owned-child SIGKILL proof requires Linux")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	fgaEndpoint, err := testutil.SharedOpenFGA(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	unique := time.Now().UnixNano()
	dsn, err := pg.CreateDatabase(ctx, fmt.Sprintf("it_recovery_%d", unique))
	if err != nil {
		t.Fatal(err)
	}
	database, err := db.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(fgaEndpoint, "http://") && !strings.HasPrefix(fgaEndpoint, "https://") {
		fgaEndpoint = "http://" + fgaEndpoint
	}
	storeName := fmt.Sprintf("event-recovery-%d", unique)
	fga, err := authz.NewOpenFGAStore(ctx, fgaEndpoint, storeName)
	if err != nil {
		t.Fatal(err)
	}
	capture, err := agentfleet.StartEventRecoveryCapture(ctx, database, fmt.Sprintf("w6_%d", unique))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = capture.Close(context.Background()) }()

	t.Setenv("INARI_OUTBOX_CLAIM_LEASE", "1200ms")
	t.Setenv("INARI_OUTBOX_POLL_INTERVAL", "10ms")
	t.Setenv("INARI_OUTBOX_LISTENER_ENABLED", "false")
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	targetID := appendRecoveryClusterEvent(t, ctx, database, "target")
	markerPath := filepath.Join(t.TempDir(), "victim-marker.json")
	logs := &bytes.Buffer{}
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestEventRecoveryVictimHelper$", "-test.v")
	cmd.Stdout, cmd.Stderr = logs, logs
	cmd.Env = append(os.Environ(),
		eventRecoveryHelperModeEnv+"="+eventRecoveryHelperMode,
		eventRecoveryTargetEnv+"="+strconv.FormatInt(targetID, 10),
		eventRecoveryMarkerEnv+"="+markerPath,
		"INARI_DATABASE_URL="+dsn,
		"INARI_OPENFGA_API_URL="+fgaEndpoint,
		"INARI_OPENFGA_STORE_NAME="+storeName,
		"INARI_OUTBOX_CLAIM_LEASE="+cfg.OutboxClaimLease.String(),
		"INARI_OUTBOX_POLL_INTERVAL="+cfg.OutboxPollInterval.String(),
		"INARI_OUTBOX_LISTENER_ENABLED=false",
	)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	childExited := false
	defer func() {
		if !childExited && cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
		if t.Failed() {
			t.Logf("owned helper output: %s", logs.String())
		}
	}()

	marker := waitForVictimMarker(t, ctx, markerPath)
	if marker.EventID != targetID || marker.Attempts != 1 || marker.ClaimToken == "" || marker.LeaseExpiresAt.IsZero() {
		t.Fatalf("victim marker = %+v", marker)
	}
	assertRecoveryParentEffect(t, ctx, fga, "cluster:target", 1)
	assertRecoveryDelivery(t, ctx, database, targetID, "claimed", 1)
	// Hold the live victim past lease/3 so at least one canonical Renew commits
	// before process loss. CDC retains the complete renewal history.
	time.Sleep(700 * time.Millisecond)
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	waitErr := cmd.Wait()
	childExited = true
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) {
		t.Fatalf("victim wait error = %v, want unclean SIGKILL exit", waitErr)
	}
	status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("victim process state = %+v, want SIGKILL", cmd.ProcessState)
	}
	assertRecoveryParentEffect(t, ctx, fga, "cluster:target", 1)
	assertRecoveryDelivery(t, ctx, database, targetID, "claimed", 1)

	if err := capture.ReadCommitted(ctx); err != nil {
		t.Fatal(err)
	}
	finalExpiry, finalSequence := finalVictimExpiry(t, capture.Transitions, marker)
	backlog := make([]int64, 0, agentfleet.EventRecoveryBacklogCount)
	for i := 0; i < agentfleet.EventRecoveryBacklogCount; i++ {
		backlog = append(backlog, appendRecoveryClusterEvent(t, ctx, database, fmt.Sprintf("backlog-%03d", i)))
	}
	waitForDBTime(t, ctx, database, finalExpiry)

	canonical, err := selectEventRecoveryCanonicalHandler(fga)
	if err != nil {
		t.Fatal(err)
	}
	survivor, err := audit.NewWorker(ctx, database, cfg.OutboxPollInterval,
		[]audit.NamedHandler{canonical},
		audit.WithWorkerBatch(cfg.OutboxWorkerBatch),
		audit.WithWorkerLease(cfg.OutboxClaimLease),
		audit.WithWorkerListener(cfg.OutboxListenerEnabled),
		audit.WithWorkerRetryBounds(cfg.OutboxRetryMin, cfg.OutboxRetryMax),
		audit.WithWorkerMetrics(metrics.OutboxMetrics{}),
	)
	if err != nil {
		t.Fatal(err)
	}
	allIDs := append([]int64{targetID}, backlog...)
	for pass := 0; pass < 6; pass++ {
		if _, err := survivor.DeliverOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if recoveryDeliveredCount(t, ctx, database, allIDs) == len(allIDs) {
			break
		}
	}
	if err := capture.ReadCommitted(ctx); err != nil {
		t.Fatal(err)
	}
	assertRecoveryClaims(t, capture.Transitions, marker, finalExpiry, finalSequence)
	for _, id := range allIDs {
		wantAttempts := 1
		if id == targetID {
			wantAttempts = 2
		}
		assertRecoveryDelivery(t, ctx, database, id, "delivered", wantAttempts)
		clusterID := fmt.Sprintf("cluster:backlog-%03d", id-2)
		if id == targetID {
			clusterID = "cluster:target"
		}
		assertRecoveryParentEffect(t, ctx, fga, clusterID, 1)
	}
}

func appendRecoveryClusterEvent(t *testing.T, ctx context.Context, database *db.DB, suffix string) int64 {
	t.Helper()
	if err := database.WithTx(ctx, func(tx pgx.Tx) error {
		return audit.AppendOutbox(ctx, tx, "org:recovery", types.EventClusterCreated, types.ClusterPayload{OrgID: "org:recovery", ClusterID: "cluster:" + suffix})
	}); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := database.Pool.QueryRow(ctx, "SELECT max(id) FROM outbox").Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func waitForVictimMarker(t *testing.T, ctx context.Context, path string) eventRecoveryVictimMarker {
	t.Helper()
	for {
		raw, err := os.ReadFile(path)
		if err == nil {
			var marker eventRecoveryVictimMarker
			if err := json.Unmarshal(raw, &marker); err != nil {
				t.Fatal(err)
			}
			return marker
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("victim marker not observed: %v", ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func finalVictimExpiry(t *testing.T, transitions []agentfleet.ClaimTransition, marker eventRecoveryVictimMarker) (time.Time, uint64) {
	t.Helper()
	final := marker.LeaseExpiresAt
	var sequence uint64
	for _, transition := range transitions {
		if transition.ClaimToken == marker.ClaimToken && (transition.Kind == "claim" || transition.Kind == "renew") && transition.LeaseExpiresAt.After(final) {
			final = transition.LeaseExpiresAt
			sequence = transition.Sequence
		}
	}
	if sequence == 0 {
		for _, transition := range transitions {
			if transition.Kind == "claim" && transition.ClaimToken == marker.ClaimToken {
				sequence = transition.Sequence
			}
		}
	}
	if sequence == 0 {
		t.Fatal("victim claim was not preserved by committed-change capture")
	}
	return final, sequence
}

func waitForDBTime(t *testing.T, ctx context.Context, database *db.DB, target time.Time) {
	t.Helper()
	for {
		var now time.Time
		if err := database.Pool.QueryRow(ctx, "SELECT now()").Scan(&now); err != nil {
			t.Fatal(err)
		}
		if !now.Before(target) {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func assertRecoveryClaims(t *testing.T, transitions []agentfleet.ClaimTransition, marker eventRecoveryVictimMarker, finalExpiry time.Time, finalSequence uint64) {
	t.Helper()
	var claims []agentfleet.ClaimTransition
	renewals := 0
	var completes int
	for _, transition := range transitions {
		if transition.EventID != marker.EventID {
			continue
		}
		switch transition.Kind {
		case "claim":
			claims = append(claims, transition)
		case "renew":
			renewals++
			if transition.Sequence > finalSequence {
				t.Fatal("victim renewal followed final-expiry capture")
			}
		case "complete":
			completes++
			if transition.CompletedAt.Before(finalExpiry) {
				t.Fatal("survivor completion preceded final victim expiry")
			}
		}
	}
	if len(claims) != 2 || renewals == 0 || completes != 1 {
		t.Fatalf("claims/renewals/completions = %d/%d/%d, want 2/at-least-1/1", len(claims), renewals, completes)
	}
	if claims[0].ClaimToken != marker.ClaimToken || claims[0].Attempts != 1 || claims[1].Attempts != 2 {
		t.Fatalf("claim history = %+v", claims)
	}
	if claims[0].ClaimToken == claims[1].ClaimToken || claims[0].LeasedBy == claims[1].LeasedBy {
		t.Fatal("victim/survivor claim identity was not distinct")
	}
	if claims[1].LeasedAt.Before(finalExpiry) {
		t.Fatal("survivor claim preceded final victim expiry")
	}
}

func assertRecoveryDelivery(t *testing.T, ctx context.Context, database *db.DB, eventID int64, wantStatus string, wantAttempts int) {
	t.Helper()
	var status string
	var attempts int
	var completedAt *time.Time
	if err := database.Pool.QueryRow(ctx, "SELECT status,attempts,completed_at FROM outbox_deliveries WHERE outbox_event_id=$1 AND handler_name=$2", eventID, agentfleet.EventRecoveryHandler).Scan(&status, &attempts, &completedAt); err != nil {
		t.Fatal(err)
	}
	if status != wantStatus || attempts != wantAttempts {
		t.Fatalf("delivery status/attempts = %s/%d, want %s/%d", status, attempts, wantStatus, wantAttempts)
	}
	if wantStatus == "delivered" && completedAt == nil {
		t.Fatal("delivered outcome lacks DB completed_at")
	}
	if wantStatus == "claimed" && completedAt != nil {
		t.Fatal("crashed claim was falsely completed")
	}
}

func assertRecoveryParentEffect(t *testing.T, ctx context.Context, store *authz.OpenFGAStore, clusterID string, want int) {
	t.Helper()
	tuples, err := store.ReadTuples(ctx, authz.ClusterObject(clusterID), authz.RelationParent)
	if err != nil {
		t.Fatal(err)
	}
	if len(tuples) != want {
		t.Fatalf("visible parent effects = %d, want %d", len(tuples), want)
	}
}

func recoveryDeliveredCount(t *testing.T, ctx context.Context, database *db.DB, ids []int64) int {
	t.Helper()
	var count int
	if err := database.Pool.QueryRow(ctx, "SELECT count(*) FROM outbox_deliveries WHERE outbox_event_id=ANY($1::bigint[]) AND handler_name=$2 AND status='delivered'", ids, agentfleet.EventRecoveryHandler).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}
