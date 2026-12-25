//go:build integration

package leaderlease

import (
	"context"
	"testing"
	"time"
)

// TestSimultaneousAcquireExactlyOneWinner checks one cold, atomic store round.
// Every contestant must return from exactly one store.acquire call; the round
// TTL exceeds its bounded context so expiry cannot create a sequential grant.
func TestSimultaneousAcquireExactlyOneWinner(t *testing.T) {
	url := setupPG(t)
	database := newTestDatabase(t, url)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const name = "simultaneous-atomic-round"
	const roundTTL = time.Minute
	requireLeaseRowAbsent(t, database, name)

	const n = 8
	stores := make([]store, n)
	for i := range stores {
		stores[i] = newStore(t, url)
	}
	winner := requireSingleStoreGrant(t, ctx, stores, name, "simultaneous-round", roundTTL)
	deferStoreGrantRelease(t, stores[winner.contestant], name, winner.holder)
	row := readLeaseRow(t, database, name)
	if row.Holder != winner.holder {
		t.Fatalf("row holder = %s, want sole winner %s", row.Holder, winner.holder)
	}
	if !row.ExpiresAt.After(row.ObservedAt) || !row.ExpiresAt.After(row.AcquiredAt) {
		t.Fatalf("sole winner has invalid DB interval: %+v", row)
	}

	releaseStoreGrant(t, stores[winner.contestant], name, winner.holder)
	requireLeaseRowAbsent(t, database, name)
}

// TestHerdFailoverSingleWinner establishes the old grant's expiry on the DB
// clock, then runs the same fully-accounted atomic round. The new DB-valid
// interval must begin no earlier than the old interval ended.
func TestHerdFailoverSingleWinner(t *testing.T) {
	url := setupPG(t)
	database := newTestDatabase(t, url)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const name = "herd-failover-atomic-round"
	const oldTTL = time.Second
	const roundTTL = time.Minute

	holderCtx, holderCancel := context.WithCancel(context.Background())
	la := newLeaser(t, url, "old-holder", oldTTL)
	oldLease, err := la.Acquire(holderCtx, name)
	if err != nil {
		t.Fatalf("old holder acquire: %v", err)
	}
	holderCancel() // pod death: stop renewal without deleting the row
	select {
	case <-oldLease.Done():
	case <-ctx.Done():
		t.Fatalf("old renewal loop did not stop: %v", ctx.Err())
	}
	oldRow := readLeaseRow(t, database, name)
	if now := waitForDBClock(t, database, oldRow.ExpiresAt); now.Before(oldRow.ExpiresAt) {
		t.Fatalf("DB clock %s has not reached old expiry %s", now, oldRow.ExpiresAt)
	}

	const n = 6
	stores := make([]store, n)
	for i := range stores {
		stores[i] = newStore(t, url)
	}
	winner := requireSingleStoreGrant(t, ctx, stores, name, "herd-failover-round", roundTTL)
	deferStoreGrantRelease(t, stores[winner.contestant], name, winner.holder)
	newRow := readLeaseRow(t, database, name)
	if newRow.Holder != winner.holder {
		t.Fatalf("row holder = %s, want sole failover winner %s", newRow.Holder, winner.holder)
	}
	if newRow.AcquiredAt.Before(oldRow.ExpiresAt) {
		t.Fatalf("DB-valid intervals overlap: old expires %s, new acquired %s", oldRow.ExpiresAt, newRow.AcquiredAt)
	}
	if !newRow.ExpiresAt.After(newRow.AcquiredAt) || !newRow.ExpiresAt.After(newRow.ObservedAt) {
		t.Fatalf("new winner has invalid DB interval: %+v", newRow)
	}

	requireStaleHolderExcluded(t, database, newStore(t, url), name, "old-holder", winner.holder, roundTTL)
	releaseStoreGrant(t, stores[winner.contestant], name, winner.holder)
	requireLeaseRowAbsent(t, database, name)
}
