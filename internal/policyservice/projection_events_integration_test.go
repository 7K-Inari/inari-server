//go:build integration

package policyservice_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/7K-Inari/inari-server/internal/types"
)

func TestPolicyPackCreateEmitsTransactionalProjectionEvent(t *testing.T) {
	svc, _, database := itService(t)
	ctx := context.Background()
	manifests := json.RawMessage(`[{"apiVersion":"kyverno.io/v1","kind":"ClusterPolicy","metadata":{"name":"require-labels"}}]`)
	pack, err := svc.CreatePolicyPack(ctx, "user-1", "org:1", "projection", types.PolicyPackEngineKyverno, "", "1.0.0", nil, manifests)
	if err != nil {
		t.Fatal(err)
	}
	var payload types.PolicyPackAssignedPayload
	if err := database.Pool.QueryRow(ctx, `SELECT payload FROM outbox WHERE org_id='org:1' AND event_type='policy_pack.created'`).Scan(&payload); err != nil {
		t.Fatalf("policy_pack.created outbox row: %v", err)
	}
	if payload.OrgID != "org:1" || payload.PackID != pack.ID || payload.AssignmentID != "" {
		t.Fatalf("policy_pack.created payload = %+v, want exact pack without assignment", payload)
	}
	var count int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE org_id='org:1' AND event_type='policy_pack.created'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("policy_pack.created count = %d, want 1", count)
	}
}
