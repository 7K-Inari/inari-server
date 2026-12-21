//go:build integration

package inventory

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/types"
)

func newStatusInstance(t *testing.T, database *db.DB, orgID, clusterID string, ref types.ResourceRef) *types.ResourceInstance {
	t.Helper()
	inst := &types.ResourceInstance{
		ID: newULID(), OrgID: orgID, ClusterID: clusterID, CatalogItemID: "platform:test", Version: "1.0.0",
		Spec: json.RawMessage(`{}`), ResourceRef: ref, State: types.InstanceStatePending,
		ManagementMode: types.ManagementModeAdopt, Health: "unknown",
	}
	if err := NewStore().Create(context.Background(), database.Pool, inst); err != nil {
		t.Fatal(err)
	}
	return inst
}

func inventoryEventCounts(t *testing.T, database *db.DB, action, eventType string) (int, int) {
	t.Helper()
	var auditCount, outboxCount int
	if err := database.Pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_events WHERE action = $1`, action).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if err := database.Pool.QueryRow(context.Background(), `SELECT count(*) FROM outbox WHERE event_type = $1`, eventType).Scan(&outboxCount); err != nil {
		t.Fatal(err)
	}
	return auditCount, outboxCount
}

func instanceUpdatedAt(t *testing.T, database *db.DB, id string) time.Time {
	t.Helper()
	var updated time.Time
	if err := database.Pool.QueryRow(context.Background(), `SELECT updated_at FROM resource_instances WHERE id = $1`, id).Scan(&updated); err != nil {
		t.Fatal(err)
	}
	return updated
}

func TestGenericStatusIdenticalReconnectIsAtomicNoOp(t *testing.T) {
	database, ctx := setupStoreTest(t)
	seedOrg(t, database, ctx, "org:1", "acme")
	clusterID := seedCluster(t, database, ctx, "org:1", "prod")
	ref := types.ResourceRef{Kind: "Deployment", Name: "web", Namespace: "apps"}
	inst := newStatusInstance(t, database, "org:1", clusterID, ref)
	svc := NewService(database, NewStore(), audit.NewStore(), nil)
	upd := StatusUpdate{Resource: ref, Health: "healthy", Sync: "synced", Message: "ready"}
	for i := 0; i < 2; i++ {
		matched, err := svc.ApplyStatus(ctx, "org:1", clusterID, upd)
		if err != nil || !matched {
			t.Fatalf("ApplyStatus %d matched=%v err=%v", i, matched, err)
		}
		if i == 0 {
			time.Sleep(10 * time.Millisecond)
		}
	}
	auditCount, outboxCount := inventoryEventCounts(t, database, "instance.status", types.EventInstanceStatus)
	if auditCount != 1 || outboxCount != 1 {
		t.Fatalf("duplicate report audit/outbox = %d/%d, want 1/1", auditCount, outboxCount)
	}
	firstMaterial := instanceUpdatedAt(t, database, inst.ID)
	matched, err := svc.ApplyStatus(ctx, "org:1", clusterID, StatusUpdate{Resource: ref, Health: "degraded", Sync: "synced", Message: "ready"})
	if err != nil || !matched {
		t.Fatalf("material change matched=%v err=%v", matched, err)
	}
	auditCount, outboxCount = inventoryEventCounts(t, database, "instance.status", types.EventInstanceStatus)
	if auditCount != 2 || outboxCount != 2 {
		t.Fatalf("material change audit/outbox = %d/%d, want 2/2", auditCount, outboxCount)
	}
	if !instanceUpdatedAt(t, database, inst.ID).After(firstMaterial) {
		t.Fatal("material status change did not advance updated_at")
	}
}

func TestAppStatusComparesEveryMaterialFieldAndSuppressesDuplicates(t *testing.T) {
	database, ctx := setupStoreTest(t)
	seedOrg(t, database, ctx, "org:1", "acme")
	clusterID := seedCluster(t, database, ctx, "org:1", "prod")
	inst := newStatusInstance(t, database, "org:1", clusterID, types.ResourceRef{})
	svc := NewService(database, NewStore(), audit.NewStore(), nil)
	ref := types.ResourceRef{Kind: "Application", Name: "inari-" + strings.ToLower(inst.ID), Namespace: "argocd"}
	finished := time.Date(2026, 9, 11, 10, 0, 0, 0, time.UTC)
	upd := StatusUpdate{
		Resource: ref, Health: "healthy", Sync: "synced", Message: "ready", ObservedRevision: "rev-1",
		SyncOperationID: "op-1", SyncOperationPhase: "succeeded", OperationFinishedAt: finished,
	}
	matched, err := svc.ApplyStatus(ctx, "org:1", clusterID, upd)
	if err != nil || !matched {
		t.Fatalf("first app status matched=%v err=%v", matched, err)
	}
	firstUpdated := instanceUpdatedAt(t, database, inst.ID)
	matched, err = svc.ApplyStatus(ctx, "org:1", clusterID, upd)
	if err != nil || !matched {
		t.Fatalf("duplicate app status matched=%v err=%v", matched, err)
	}
	if got := instanceUpdatedAt(t, database, inst.ID); !got.Equal(firstUpdated) {
		t.Fatalf("identical app status bumped updated_at: %v -> %v", firstUpdated, got)
	}
	auditCount, outboxCount := inventoryEventCounts(t, database, "instance.app_status", types.EventInstanceStatus)
	if auditCount != 1 || outboxCount != 1 {
		t.Fatalf("initial app duplicate audit/outbox = %d/%d", auditCount, outboxCount)
	}
	transitions := []struct {
		name   string
		mutate func(*StatusUpdate)
	}{
		{"health", func(u *StatusUpdate) { u.Health = "degraded" }},
		{"sync", func(u *StatusUpdate) { u.Sync = "outofsync" }},
		{"message", func(u *StatusUpdate) { u.Message = "broken" }},
		{"observed revision", func(u *StatusUpdate) { u.ObservedRevision = "rev-2" }},
		{"operation identity", func(u *StatusUpdate) { u.SyncOperationID = "op-2" }},
		{"operation phase", func(u *StatusUpdate) { u.SyncOperationPhase = "running" }},
		{"operation finish", func(u *StatusUpdate) { u.OperationFinishedAt = finished.Add(time.Minute) }},
		{"empty operation finish", func(u *StatusUpdate) { u.OperationFinishedAt = time.Time{} }},
	}
	for i, transition := range transitions {
		t.Run(transition.name, func(t *testing.T) {
			transition.mutate(&upd)
			matched, err := svc.ApplyStatus(ctx, "org:1", clusterID, upd)
			if err != nil || !matched {
				t.Fatalf("material app status matched=%v err=%v", matched, err)
			}
			auditCount, outboxCount = inventoryEventCounts(t, database, "instance.app_status", types.EventInstanceStatus)
			if auditCount != i+2 || outboxCount != i+2 {
				t.Fatalf("material transition audit/outbox = %d/%d, want %d", auditCount, outboxCount, i+2)
			}
			updated := instanceUpdatedAt(t, database, inst.ID)
			matched, err = svc.ApplyStatus(ctx, "org:1", clusterID, upd)
			if err != nil || !matched {
				t.Fatalf("transition duplicate matched=%v err=%v", matched, err)
			}
			auditCount, outboxCount = inventoryEventCounts(t, database, "instance.app_status", types.EventInstanceStatus)
			if auditCount != i+2 || outboxCount != i+2 || !instanceUpdatedAt(t, database, inst.ID).Equal(updated) {
				t.Fatalf("transition duplicate caused a write: audit/outbox=%d/%d", auditCount, outboxCount)
			}
		})
	}
}

func TestAppStatusPostgresMicrosecondReplayIsNoOp(t *testing.T) {
	database, ctx := setupStoreTest(t)
	seedOrg(t, database, ctx, "org:1", "acme")
	clusterID := seedCluster(t, database, ctx, "org:1", "prod")
	inst := newStatusInstance(t, database, "org:1", clusterID, types.ResourceRef{})
	svc := NewService(database, NewStore(), audit.NewStore(), nil)
	finished := time.Date(2026, 11, 21, 1, 1, 0, 123456789, time.UTC)
	upd := StatusUpdate{
		Resource: types.ResourceRef{Kind: "Application", Name: "inari-" + strings.ToLower(inst.ID), Namespace: "argocd"},
		Health:   "healthy", Sync: "synced", Message: "ready", ObservedRevision: "rev-1",
		SyncOperationID: "op-1", SyncOperationPhase: "succeeded", OperationFinishedAt: finished,
	}
	if matched, err := svc.ApplyStatus(ctx, "org:1", clusterID, upd); err != nil || !matched {
		t.Fatalf("first app status matched=%v err=%v", matched, err)
	}
	var stored time.Time
	if err := database.Pool.QueryRow(ctx, `SELECT operation_finished_at FROM resource_instances WHERE id = $1`, inst.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored.Nanosecond() != 123456000 {
		t.Fatalf("stored operation_finished_at = %s, want pgx/PostgreSQL microsecond truncation", stored)
	}
	firstUpdated := instanceUpdatedAt(t, database, inst.ID)
	auditCount, outboxCount := inventoryEventCounts(t, database, "instance.app_status", types.EventInstanceStatus)
	if auditCount != 1 || outboxCount != 1 {
		t.Fatalf("initial app status audit/outbox = %d/%d, want 1/1", auditCount, outboxCount)
	}

	if matched, err := svc.ApplyStatus(ctx, "org:1", clusterID, upd); err != nil || !matched {
		t.Fatalf("identical app replay matched=%v err=%v", matched, err)
	}
	if got := instanceUpdatedAt(t, database, inst.ID); !got.Equal(firstUpdated) {
		t.Fatalf("identical sub-microsecond replay bumped updated_at: %v -> %v", firstUpdated, got)
	}
	auditCount, outboxCount = inventoryEventCounts(t, database, "instance.app_status", types.EventInstanceStatus)
	if auditCount != 1 || outboxCount != 1 {
		t.Fatalf("identical sub-microsecond replay audit/outbox = %d/%d, want 1/1", auditCount, outboxCount)
	}

	// A change visible at PostgreSQL precision must remain material.
	time.Sleep(time.Millisecond)
	upd.OperationFinishedAt = finished.Add(time.Microsecond)
	if matched, err := svc.ApplyStatus(ctx, "org:1", clusterID, upd); err != nil || !matched {
		t.Fatalf("material timestamp change matched=%v err=%v", matched, err)
	}
	auditCount, outboxCount = inventoryEventCounts(t, database, "instance.app_status", types.EventInstanceStatus)
	if auditCount != 2 || outboxCount != 2 {
		t.Fatalf("material timestamp change audit/outbox = %d/%d, want 2/2", auditCount, outboxCount)
	}
	if got := instanceUpdatedAt(t, database, inst.ID); !got.After(firstUpdated) {
		t.Fatalf("material timestamp change did not advance updated_at: %v -> %v", firstUpdated, got)
	}
}

func TestConcurrentIdenticalAddonStatusProducesOneEvent(t *testing.T) {
	database, ctx := setupStoreTest(t)
	seedOrg(t, database, ctx, "org:1", "acme")
	clusterID := seedCluster(t, database, ctx, "org:1", "prod")
	store := NewStore()
	addon := &types.ClusterAddon{
		OrgID: "org:1", ClusterID: clusterID, CatalogItem: "platform:cert-manager",
		State: types.AddonStateManaged, DeployMode: types.AddonDeployModeApplication,
		Source: types.SourceDescriptor{Kind: types.SourceKindHelm, Helm: &types.HelmSource{RepoURL: "r", Chart: "c", Version: "v1"}},
	}
	if err := store.UpsertClusterAddon(ctx, database.Pool, addon); err != nil {
		t.Fatal(err)
	}
	svc := NewService(database, store, audit.NewStore(), nil)
	upd := StatusUpdate{
		Resource: types.ResourceRef{Kind: "Application", Name: "inari-addon-" + strings.ToLower(addon.ID)},
		Health:   "healthy", Sync: "synced",
	}
	const workers = 10
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			matched, err := svc.ApplyStatus(context.Background(), "org:1", clusterID, upd)
			if err == nil && !matched {
				err = ErrAddonNotFound
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	auditCount, outboxCount := inventoryEventCounts(t, database, "addon.app_status", types.EventAddonStatus)
	if auditCount != 1 || outboxCount != 1 {
		t.Fatalf("concurrent addon duplicate audit/outbox = %d/%d, want 1/1", auditCount, outboxCount)
	}
	var updated time.Time
	if err := database.Pool.QueryRow(ctx, `SELECT updated_at FROM cluster_addons WHERE id = $1`, addon.ID).Scan(&updated); err != nil {
		t.Fatal(err)
	}
	if matched, err := svc.ApplyStatus(ctx, "org:1", clusterID, upd); err != nil || !matched {
		t.Fatalf("addon reconnect duplicate matched=%v err=%v", matched, err)
	}
	var got time.Time
	if err := database.Pool.QueryRow(ctx, `SELECT updated_at FROM cluster_addons WHERE id = $1`, addon.ID).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if !got.Equal(updated) {
		t.Fatalf("addon duplicate bumped updated_at: %v -> %v", updated, got)
	}
}

func TestConcurrentIdenticalGenericStatusProducesOneEvent(t *testing.T) {
	database, ctx := setupStoreTest(t)
	seedOrg(t, database, ctx, "org:1", "acme")
	clusterID := seedCluster(t, database, ctx, "org:1", "prod")
	ref := types.ResourceRef{Kind: "Deployment", Name: "web", Namespace: "apps"}
	newStatusInstance(t, database, "org:1", clusterID, ref)
	svc := NewService(database, NewStore(), audit.NewStore(), nil)
	upd := StatusUpdate{Resource: ref, Health: "healthy", Sync: "synced", Message: "ready"}
	const workers = 12
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			matched, err := svc.ApplyStatus(context.Background(), "org:1", clusterID, upd)
			if err == nil && !matched {
				err = ErrInstanceNotFound
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	auditCount, outboxCount := inventoryEventCounts(t, database, "instance.status", types.EventInstanceStatus)
	if auditCount != 1 || outboxCount != 1 {
		t.Fatalf("concurrent duplicate audit/outbox = %d/%d, want 1/1", auditCount, outboxCount)
	}
}
