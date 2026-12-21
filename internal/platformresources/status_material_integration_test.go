//go:build integration

package platformresources_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/platformresources"
	"github.com/7K-Inari/inari-server/internal/types"
)

func TestIdenticalPlatformStatusWithNewObservationTimeIsNoOp(t *testing.T) {
	svc, database := itSetup(t)
	ctx := context.Background()
	r, err := svc.EnsureDesired(ctx, "org:1", types.PlatformKindTenantNamespace, "acme-apps", nil)
	if err != nil {
		t.Fatal(err)
	}
	upd := platformresources.StatusUpdate{
		Resource: types.ResourceRef{Kind: "TenantNamespace.stacks.inari.io", Name: "acme-apps"},
		Health:   "healthy", Message: "ready", ObservedAt: time.Date(2026, 9, 11, 10, 0, 0, 0, time.UTC),
	}
	matched, err := svc.ApplyStatus(ctx, "cluster-1", upd)
	if err != nil || !matched {
		t.Fatalf("first ApplyStatus matched=%v err=%v", matched, err)
	}
	before := countOutbox(t, database, types.EventPlatformResourceStatus)
	var reportedAt, updatedAt time.Time
	if err := database.Pool.QueryRow(ctx, `SELECT reported_at, updated_at FROM platform_resources WHERE id = $1`, r.ID).Scan(&reportedAt, &updatedAt); err != nil {
		t.Fatal(err)
	}
	upd.ObservedAt = upd.ObservedAt.Add(time.Hour)
	matched, err = svc.ApplyStatus(ctx, "cluster-1", upd)
	if err != nil || !matched {
		t.Fatalf("duplicate ApplyStatus matched=%v err=%v", matched, err)
	}
	if got := countOutbox(t, database, types.EventPlatformResourceStatus); got != before {
		t.Fatalf("duplicate status outbox = %d, want %d", got, before)
	}
	var gotReported, gotUpdated time.Time
	if err := database.Pool.QueryRow(ctx, `SELECT reported_at, updated_at FROM platform_resources WHERE id = $1`, r.ID).Scan(&gotReported, &gotUpdated); err != nil {
		t.Fatal(err)
	}
	if !gotReported.Equal(reportedAt) || !gotUpdated.Equal(updatedAt) {
		t.Fatalf("observation-only duplicate bumped timestamps: %v/%v -> %v/%v", reportedAt, updatedAt, gotReported, gotUpdated)
	}
	upd.Message = "changed"
	if matched, err = svc.ApplyStatus(ctx, "cluster-1", upd); err != nil || !matched {
		t.Fatalf("material ApplyStatus matched=%v err=%v", matched, err)
	}
	if got := countOutbox(t, database, types.EventPlatformResourceStatus); got != before+1 {
		t.Fatalf("material status outbox = %d, want %d", got, before+1)
	}
}

func TestConcurrentIdenticalPlatformStatusProducesOneEvent(t *testing.T) {
	svc, database := itSetup(t)
	ctx := context.Background()
	r, err := svc.EnsureDesired(ctx, "org:1", types.PlatformKindTenantNamespace, "acme-apps", nil)
	if err != nil {
		t.Fatal(err)
	}
	upd := platformresources.StatusUpdate{
		Resource: types.ResourceRef{Kind: "TenantNamespace.stacks.inari.io", Name: "acme-apps"},
		Health:   "healthy", Message: "ready",
	}
	before := countOutbox(t, database, types.EventPlatformResourceStatus)
	const workers = 10
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			matched, err := svc.ApplyStatus(context.Background(), "cluster-1", upd)
			if err == nil && !matched {
				err = platformresources.ErrResourceNotFound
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
	if got := countOutbox(t, database, types.EventPlatformResourceStatus); got != before+1 {
		t.Fatalf("concurrent status outbox = %d, want %d", got, before+1)
	}
	var auditCount int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_events
		WHERE action = 'platform-resource.status' AND object_id = $1`, r.ID).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 1 {
		t.Fatalf("concurrent status audit rows = %d, want 1", auditCount)
	}
}
