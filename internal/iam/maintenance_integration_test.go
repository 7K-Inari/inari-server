//go:build integration

package iam

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestPostgresGlobalMaintenanceFenceQuiescesWholeProjection(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	seedProjectionDefaults(t, fixture)
	backend := newMemoryProjectionBackend()
	projector := newMemoryProjector(t, fixture, backend)
	fence, err := NewPostgresGlobalMaintenanceFence(fixture.database, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	lease, err := fence.AcquireGlobalMaintenance(ctx)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := projector.ReconcileOrganization(ctx, fixture.orgs[0])
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("projection completed during full cleanup: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	if got := len(backend.snapshot()); got != 0 {
		t.Fatalf("projection wrote %d tuples while fenced", got)
	}
	if err := lease.ReleaseGlobalMaintenance(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("projection after maintenance release: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("projection remained blocked after maintenance release")
	}
	if got := len(backend.snapshot()); got == 0 {
		t.Fatal("projection did not converge after maintenance release")
	}
}

func TestPostgresGlobalMaintenanceFenceQuiescesApplyAndRenewsAcrossBoot(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	ctx := context.Background()
	fence, err := NewPostgresGlobalMaintenanceFence(fixture.database, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := fence.AcquireGlobalMaintenance(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := lease.RenewGlobalMaintenance(ctx); err != nil {
		t.Fatal(err)
	}
	if err := lease.ValidateGlobalMaintenance(ctx); err != nil {
		t.Fatal(err)
	}

	writerStarted := make(chan struct{})
	writerAcquired := make(chan error, 1)
	go func() {
		close(writerStarted)
		writerAcquired <- fixture.database.WithTx(ctx, func(tx pgx.Tx) error {
			return lockGlobalMaintenanceShared(ctx, tx)
		})
	}()
	<-writerStarted
	select {
	case err := <-writerAcquired:
		t.Fatalf("apply acquired shared lock during full cleanup: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	if err := lease.ReleaseGlobalMaintenance(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-writerAcquired:
		if err != nil {
			t.Fatalf("apply after maintenance release: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("apply remained blocked after maintenance release")
	}

	// A fresh acquisition models second boot and proves ownership/lock cleanup.
	second, err := fence.AcquireGlobalMaintenance(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.RenewGlobalMaintenance(ctx); err != nil {
		t.Fatal(err)
	}
	if err := second.ReleaseGlobalMaintenance(ctx); err != nil {
		t.Fatal(err)
	}
}
