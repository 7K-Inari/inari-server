//go:build integration

package leaderlease

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
)

// setupPG creates a fresh migrated database on the shared Postgres container.
func setupPG(t *testing.T) string {
	t.Helper()
	pg, err := testutil.SharedPostgres(context.Background())
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	return database.Pool.Config().ConnString()
}

func newTestDatabase(t *testing.T, url string) *db.DB {
	t.Helper()
	database, err := db.Connect(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(database.Close)
	return database
}

// newLeaser connects an independent pool — one per simulated process.
func newLeaser(t *testing.T, url, holder string, ttl time.Duration) Leaser {
	t.Helper()
	database := newTestDatabase(t, url)
	return New(database, Config{
		Holder:        holder,
		TTL:           ttl,
		RenewInterval: ttl / 5,
		AcquireRetry:  50 * time.Millisecond,
	})
}

func newStore(t *testing.T, url string) *pgStore {
	t.Helper()
	return &pgStore{pool: newTestDatabase(t, url).Pool}
}

type observedLeaseRow struct {
	Holder     string
	AcquiredAt time.Time
	ExpiresAt  time.Time
	ObservedAt time.Time
}

func readLeaseRow(t *testing.T, database *db.DB, name string) observedLeaseRow {
	t.Helper()
	var row observedLeaseRow
	if err := database.Pool.QueryRow(context.Background(), `SELECT holder, acquired_at, expires_at, now() FROM leader_leases WHERE name = $1`, name).Scan(
		&row.Holder, &row.AcquiredAt, &row.ExpiresAt, &row.ObservedAt,
	); err != nil {
		t.Fatalf("read lease row %s: %v", name, err)
	}
	return row
}

func requireLeaseRowAbsent(t *testing.T, database *db.DB, name string) {
	t.Helper()
	var holder string
	err := database.Pool.QueryRow(context.Background(), `SELECT holder FROM leader_leases WHERE name = $1`, name).Scan(&holder)
	if errors.Is(err, pgx.ErrNoRows) {
		return
	}
	if err != nil {
		t.Fatalf("read lease row %s: %v", name, err)
	}
	t.Fatalf("lease row %s still held by %s", name, holder)
}

func releaseStoreGrant(t *testing.T, s store, name, holder string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.release(ctx, name, holder); err != nil {
		t.Fatalf("release %s by %s: %v", name, holder, err)
	}
}

func deferStoreGrantRelease(t *testing.T, s store, name, holder string) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.release(ctx, name, holder)
	})
}

func releaseLease(t *testing.T, lease Lease) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := lease.Release(ctx); err != nil {
		t.Fatalf("release lease: %v", err)
	}
}

func deferLeaseRelease(t *testing.T, lease Lease) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = lease.Release(ctx)
	})
}

func waitForDBClock(t *testing.T, database *db.DB, target time.Time) time.Time {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var now time.Time
		if err := database.Pool.QueryRow(ctx, `SELECT now()`).Scan(&now); err != nil {
			t.Fatalf("read DB clock: %v", err)
		}
		if !now.Before(target) {
			return now
		}
		select {
		case <-ctx.Done():
			t.Fatalf("DB clock did not reach %s: %v", target, ctx.Err())
		case <-ticker.C:
		}
	}
}

func requireStaleHolderExcluded(t *testing.T, database *db.DB, stale store, name, staleHolder, currentHolder string, ttl time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	before := readLeaseRow(t, database, name)
	if before.Holder != currentHolder {
		t.Fatalf("holder before stale operations = %s, want %s", before.Holder, currentHolder)
	}
	if ok, err := stale.renew(ctx, name, staleHolder, ttl); err != nil || ok {
		t.Fatalf("stale renewal = (%t, %v), want (false, nil)", ok, err)
	}
	if err := stale.release(ctx, name, staleHolder); err != nil {
		t.Fatalf("stale release: %v", err)
	}
	after := readLeaseRow(t, database, name)
	if after.Holder != currentHolder || !after.AcquiredAt.Equal(before.AcquiredAt) {
		t.Fatalf("stale operations changed current grant: before=%+v after=%+v", before, after)
	}
	if !after.ExpiresAt.After(after.ObservedAt) {
		t.Fatalf("current holder %s has expired at DB time %s", currentHolder, after.ObservedAt)
	}
}

// TestTwoProcessContention checks exclusion during one DB-valid interval and
// a voluntary handoff. It does not assert downstream side-effect fencing.
func TestTwoProcessContention(t *testing.T) {
	url := setupPG(t)
	database := newTestDatabase(t, url)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const name = "two-process-lease"
	const ttl = time.Minute

	la := newLeaser(t, url, "replica-a", ttl)
	leaseA, err := la.Acquire(ctx, name)
	if err != nil {
		t.Fatalf("replica A acquire: %v", err)
	}
	deferLeaseRelease(t, leaseA)
	rowA := readLeaseRow(t, database, name)
	if rowA.Holder != "replica-a" || !rowA.ExpiresAt.After(rowA.ObservedAt) {
		t.Fatalf("invalid initial A grant: %+v", rowA)
	}

	storeA := newStore(t, url)
	storeB := newStore(t, url)
	if acquired, err := storeB.acquire(ctx, name, "replica-b", ttl); err != nil || acquired {
		t.Fatalf("B acquire during valid A interval = (%t, %v), want (false, nil)", acquired, err)
	}

	releaseLease(t, leaseA)
	requireLeaseRowAbsent(t, database, name)
	acquired, err := storeB.acquire(ctx, name, "replica-b", ttl)
	if err != nil || !acquired {
		t.Fatalf("B acquire after voluntary handoff = (%t, %v), want (true, nil)", acquired, err)
	}
	deferStoreGrantRelease(t, storeB, name, "replica-b")
	rowB := readLeaseRow(t, database, name)
	if rowB.Holder != "replica-b" || !rowB.ExpiresAt.After(rowB.ObservedAt) {
		t.Fatalf("invalid B grant after handoff: %+v", rowB)
	}
	requireStaleHolderExcluded(t, database, storeA, name, "replica-a", "replica-b", ttl)
	releaseStoreGrant(t, storeB, name, "replica-b")
	requireLeaseRowAbsent(t, database, name)
}

// TestFailoverOnRenewalStop simulates pod death and checks both the failover
// bound and non-overlapping DB-valid intervals for the two distinct grants.
func TestFailoverOnRenewalStop(t *testing.T) {
	url := setupPG(t)
	database := newTestDatabase(t, url)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const name = "failover-lease"
	const ttl = time.Second

	la := newLeaser(t, url, "replica-a", ttl)
	lb := newLeaser(t, url, "replica-b", ttl)
	holderCtx, holderCancel := context.WithCancel(context.Background())
	leaseA, err := la.Acquire(holderCtx, name)
	if err != nil {
		t.Fatalf("replica A acquire: %v", err)
	}

	start := time.Now()
	holderCancel() // pod death: renewals stop without releasing the row
	select {
	case <-leaseA.Done():
	case <-ctx.Done():
		t.Fatalf("holder context did not stop renewal: %v", ctx.Err())
	}
	rowA := readLeaseRow(t, database, name)
	leaseB, err := lb.Acquire(ctx, name)
	if err != nil {
		t.Fatalf("replica B acquire after failover: %v", err)
	}
	deferLeaseRelease(t, leaseB)
	if took := time.Since(start); took > 3*ttl {
		t.Fatalf("failover took %v, want within ~%v", took, 3*ttl)
	}
	rowB := readLeaseRow(t, database, name)
	if rowB.Holder != "replica-b" {
		t.Fatalf("failover holder = %s, want replica-b", rowB.Holder)
	}
	if rowB.AcquiredAt.Before(rowA.ExpiresAt) {
		t.Fatalf("DB-valid intervals overlap: A expires %s, B acquired %s", rowA.ExpiresAt, rowB.AcquiredAt)
	}
	if !rowB.ExpiresAt.After(rowB.AcquiredAt) {
		t.Fatalf("invalid B expiry: %+v", rowB)
	}
	requireStaleHolderExcluded(t, database, newStore(t, url), name, "replica-a", "replica-b", ttl)
	releaseLease(t, leaseB)
	requireLeaseRowAbsent(t, database, name)
}

func TestRenewKeepsPeerOut(t *testing.T) {
	url := setupPG(t)
	database := newTestDatabase(t, url)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const name = "renew-lease"
	const ttl = time.Second

	la := newLeaser(t, url, "replica-a", ttl)
	leaseA, err := la.Acquire(ctx, name)
	if err != nil {
		t.Fatalf("replica A acquire: %v", err)
	}
	deferLeaseRelease(t, leaseA)
	original := readLeaseRow(t, database, name)
	storeB := newStore(t, url)
	if acquired, err := storeB.acquire(ctx, name, "replica-b", ttl); err != nil || acquired {
		t.Fatalf("initial B acquire = (%t, %v), want (false, nil)", acquired, err)
	}

	latest := original
	renewals := 0
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		row := readLeaseRow(t, database, name)
		if row.Holder != "replica-a" {
			t.Fatalf("holder changed while A renewed: before=%+v after=%+v", original, row)
		}
		if row.ExpiresAt.After(latest.ExpiresAt) {
			renewals++
			latest = row
		}
		if renewals > 0 && row.ObservedAt.After(original.ExpiresAt) {
			if !row.ExpiresAt.After(row.ObservedAt) {
				t.Fatalf("A row expired before observed renewal: original=%+v latest=%+v", original, row)
			}
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("no valid renewal past original expiry %s (renewals=%d latest=%+v): %v", original.ExpiresAt, renewals, latest, ctx.Err())
		case <-ticker.C:
		}
	}
	if !latest.ExpiresAt.After(original.ExpiresAt) {
		t.Fatalf("expiry did not increase: original=%+v latest=%+v", original, latest)
	}
	if acquired, err := storeB.acquire(ctx, name, "replica-b", ttl); err != nil || acquired {
		t.Fatalf("B acquire after observed renewal past original expiry = (%t, %v), want (false, nil)", acquired, err)
	}
	releaseLease(t, leaseA)
	requireLeaseRowAbsent(t, database, name)
}
