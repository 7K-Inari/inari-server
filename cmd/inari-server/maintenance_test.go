package main

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/config"
)

func TestParseMaintenance(t *testing.T) {
	if _, handled, err := parseMaintenance(nil, nil); handled || err != nil {
		t.Fatalf("ordinary invocation handled=%t err=%v", handled, err)
	}
	if _, handled, err := parseMaintenance([]string{"other"}, nil); handled || err != nil {
		t.Fatalf("unknown command handled=%t err=%v", handled, err)
	}

	replay, handled, err := parseMaintenance([]string{"outbox", "replay", "--event-id", "42", "--event-id", "43", "--handler", "notifications,authz-tuple-writer", "--handler", "clusterdex-reconcile", "--after", "2026-01-01T00:00:00Z", "--before", "2026-01-02T00:00:00Z", "--limit", "25"}, nil)
	if err != nil || !handled {
		t.Fatalf("valid replay handled=%t err=%v", handled, err)
	}
	if replay.operation != "outbox-replay" || len(replay.replay.EventIDs) != 2 || len(replay.replay.Handlers) != 3 || strings.Join(replay.replay.Handlers, ",") != "notifications,authz-tuple-writer,clusterdex-reconcile" || replay.replay.Limit != 25 || replay.replay.After.IsZero() || replay.replay.Before.IsZero() {
		t.Fatalf("parsed replay = %+v", replay)
	}

	all, _, err := parseMaintenance([]string{"outbox", "replay", "--all", "--limit", "10"}, nil)
	if err != nil || !all.replayAll {
		t.Fatalf("explicit all replay err=%v", err)
	}

	prune, _, err := parseMaintenance([]string{"outbox", "prune", "--older-than", "720h", "--batch", "500"}, nil)
	if err != nil || prune.prune.Batch != 500 || time.Since(prune.prune.Before) < 719*time.Hour {
		t.Fatalf("parsed prune = %+v err=%v", prune, err)
	}

	rebuild, _, err := parseMaintenance([]string{"authz", "rebuild", "--confirm-backup", "--confirm-writers-stopped"}, nil)
	if err != nil || !rebuild.confirmBackup || !rebuild.confirmWritersStopped {
		t.Fatalf("confirmed rebuild err=%v", err)
	}
	if _, _, err := parseMaintenance([]string{"authz", "verify"}, nil); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestParseMaintenanceUsesConfiguredReplayBatch(t *testing.T) {
	load := func() (*config.Config, error) {
		return &config.Config{OutboxReplayBatch: 25}, nil
	}
	request, handled, err := parseMaintenance([]string{"outbox", "replay", "--event-id", "42"}, load)
	if err != nil || !handled {
		t.Fatalf("default configured replay handled=%t err=%v", handled, err)
	}
	if request.replay.Limit != 25 {
		t.Fatalf("default replay limit = %d, want configured 25", request.replay.Limit)
	}
	if _, _, err := parseMaintenance([]string{"outbox", "replay", "--event-id", "42", "--limit", "25"}, load); err != nil {
		t.Fatalf("configured boundary rejected: %v", err)
	}
	if _, _, err := parseMaintenance([]string{"outbox", "replay", "--event-id", "42", "--limit", "26"}, load); err == nil {
		t.Fatal("replay limit above configured batch was accepted")
	}
}

func TestParseMaintenanceReplayConfigError(t *testing.T) {
	loadErr := errors.New("invalid maintenance config")
	_, handled, err := parseMaintenance([]string{"outbox", "replay", "--event-id", "42"}, func() (*config.Config, error) {
		return nil, loadErr
	})
	if !handled || !errors.Is(err, loadErr) {
		t.Fatalf("handled=%t err=%v, want config error", handled, err)
	}
}

func TestParseMaintenanceRejectsUnsafeInput(t *testing.T) {
	cases := [][]string{
		{"outbox"},
		{"outbox", "unknown"},
		{"outbox", "replay"},
		{"outbox", "replay", "--limit", "0", "--event-id", "1"},
		{"outbox", "replay", "--limit", "1001", "--event-id", "1"},
		{"outbox", "replay", "--event-id", "bad"},
		{"outbox", "replay", "--event-id", "1", "--after", "bad"},
		{"outbox", "replay", "--all", "--org-id", "org:1"},
		{"outbox", "prune", "--older-than", "0s"},
		{"outbox", "prune", "--older-than", "1h", "--batch", "501"},
		{"authz", "rebuild"},
		{"authz", "rebuild", "--confirm-backup"},
	}
	for _, args := range cases {
		if _, handled, err := parseMaintenance(args, nil); !handled || err == nil {
			t.Errorf("args %v: handled=%t err=%v, want handled error", args, handled, err)
		}
	}
}

func TestNormalInvocationDoesNotStartMaintenance(t *testing.T) {
	handled, err := runMaintenance(context.Background(), nil, io.Discard)
	if handled || err != nil {
		t.Fatalf("ordinary invocation handled=%t err=%v", handled, err)
	}
}

func TestUnknownMaintenanceOperationFails(t *testing.T) {
	handled, err := runMaintenance(context.Background(), []string{"outbox", "unknown"}, io.Discard)
	if !handled || err == nil || !strings.Contains(err.Error(), "unknown operation") {
		t.Fatalf("handled=%t err=%v", handled, err)
	}
}
