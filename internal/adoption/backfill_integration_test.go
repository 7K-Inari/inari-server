//go:build integration

package adoption

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/types"
)

func TestBackfillIsBoundedAttributedAndIdempotent(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	asOf := time.Date(2026, time.January, 15, 12, 5, 0, 0, time.UTC)
	if _, err := store.database.Pool.Exec(ctx, `INSERT INTO audit_events
		(id,org_id,actor,actor_class,impersonator,action,object_type,object_id,created_at) VALUES
		('00000000-0000-0000-0000-000000000001','org:a','alice','human',NULL,'deploy.requested','resource_instance','instance-a',$1),
		('00000000-0000-0000-0000-000000000002','org:a','alice','human','user:tenant-a-automation','deploy.requested','resource_instance','instance-a',$1),
		('00000000-0000-0000-0000-000000000003','org:a','agent:cluster-a','machine',NULL,'instance.status','resource_instance','instance-a',$1),
		('00000000-0000-0000-0000-000000000004','org:a','system:fleetmanager','machine',NULL,'rollout.completed','rollout','rollout-a',$1),
		('00000000-0000-0000-0000-000000000005','org:b','agent:cluster-b','machine',NULL,'cluster.registered','cluster','cluster-b',$1)`, asOf.Add(-3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.database.Pool.Exec(ctx, `INSERT INTO audit_archive
		(id,org_id,actor,action,object_type,object_id,created_at) VALUES
		('00000000-0000-0000-0000-000000000005','org:b','agent:cluster-b','cluster.registered','cluster','cluster-b',$1)`, asOf.Add(-3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	finishedAt := asOf.Add(-time.Hour)
	payload, err := json.Marshal(types.InstancePayload{
		OrgID: "org:a", InstanceID: "instance-a", ClusterID: "cluster-a", Health: "healthy",
		SyncOperationID: "operation-a", SyncOperationPhase: "Succeeded", OperationFinishedAt: &finishedAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	ignoredPayload, err := json.Marshal(types.InstancePayload{OrgID: "org:a", InstanceID: "instance-b", ClusterID: "cluster-c", Health: "healthy"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.database.Pool.Exec(ctx, `INSERT INTO outbox (org_id,event_type,payload,occurred_at) VALUES
		('org:a','instance.status',$1,$2),('org:a','instance.status',$3,$2)`, payload, asOf.Add(-2*time.Hour), ignoredPayload); err != nil {
		t.Fatal(err)
	}
	request := BackfillRequest{From: asOf.Add(-24 * time.Hour), To: asOf, Batch: 2, MaxBatches: 50}
	result, err := store.Backfill(ctx, request)
	if err != nil {
		t.Fatalf("Backfill: %v", err)
	}
	if !result.Complete || result.Facts != 4 {
		t.Fatalf("Backfill result = %+v, want complete with four canonical facts", result)
	}
	second, err := store.Backfill(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	if !second.Complete || second.Facts != 0 {
		t.Fatalf("second Backfill result = %+v, want complete idempotent replay", second)
	}
	if err := store.Refresh(ctx, asOf); err != nil {
		t.Fatal(err)
	}
	instance, err := store.Snapshot(ctx, ScopeInstance, "", Window24h, asOf)
	if err != nil {
		t.Fatal(err)
	}
	if instance.ActiveUsers != 1 || instance.ActiveOrganizations != 2 || instance.ActivelyManagedClusters != 2 {
		t.Errorf("backfilled instance aggregate = %+v, want users=1 orgs=2 clusters=2", instance)
	}
	for _, feature := range []string{FeatureDeployments, FeatureFleetRollouts} {
		states := []FeatureState{{OrgID: "org:a", Feature: feature, Enabled: true, Configured: true}, {OrgID: "org:b", Feature: feature, Enabled: true, Configured: true}}
		if err := store.PublishFeatureStates(ctx, asOf, states); err != nil {
			t.Fatal(err)
		}
		got, err := store.FeatureSnapshot(ctx, ScopeInstance, "", feature, Window24h, asOf)
		if err != nil {
			t.Fatal(err)
		}
		if got.UsingOrganizations != 1 {
			t.Errorf("backfilled %s use = %+v, want one using org", feature, got)
		}
	}
	verificationRequest := request
	verificationRequest.Verify = true
	verification, err := store.Backfill(ctx, verificationRequest)
	if err != nil || verification.Mismatches != 0 || verification.Facts != 0 {
		t.Errorf("read-only verification = %+v err=%v, want no missing facts", verification, err)
	}
	if _, err := store.database.Pool.Exec(ctx, `DELETE FROM adoption_activity_facts WHERE fact_key='audit:00000000-0000-0000-0000-000000000001:user'`); err != nil {
		t.Fatal(err)
	}
	verification, err = store.Backfill(ctx, verificationRequest)
	if err != nil || verification.Mismatches == 0 {
		t.Errorf("verification after fact removal = %+v err=%v, want fact and aggregate mismatches", verification, err)
	}
	var restored int
	if err := store.database.Pool.QueryRow(ctx, `SELECT count(*) FROM adoption_activity_facts WHERE fact_key='audit:00000000-0000-0000-0000-000000000001:user'`).Scan(&restored); err != nil {
		t.Fatal(err)
	}
	if restored != 0 {
		t.Error("verification mutated the projection by restoring a missing fact")
	}
	if _, err := store.Backfill(ctx, BackfillRequest{From: asOf.AddDate(0, -14, 0), To: asOf, Batch: 2, MaxBatches: 1}); err == nil {
		t.Error("backfill wider than 13 calendar months was accepted")
	}
}
