//go:build integration

package leaderlease

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func discardStoreGrants(stores []store, name string, attempts []storeAcquireAttempt) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, attempt := range attempts {
		if attempt.acquired {
			_ = stores[attempt.contestant].release(ctx, name, attempt.holder)
		}
	}
}

func requireSingleStoreGrant(t *testing.T, ctx context.Context, stores []store, name, roundID string, ttl time.Duration) storeAcquireAttempt {
	t.Helper()
	attempts := collectStoreAcquireRound(t, ctx, stores, name, roundID, ttl)
	var winners []storeAcquireAttempt
	var errs []error
	for _, attempt := range attempts {
		if attempt.acquired {
			winners = append(winners, attempt)
		}
		if attempt.err != nil {
			errs = append(errs, fmt.Errorf("contestant %d: %w", attempt.contestant, attempt.err))
		}
	}
	if len(errs) > 0 {
		discardStoreGrants(stores, name, attempts)
		t.Fatalf("acquire round errors: %v", errors.Join(errs...))
	}
	if len(winners) != 1 {
		discardStoreGrants(stores, name, attempts)
		t.Fatalf("want exactly 1 store-level grant from %d accounted attempts, got %d: %+v", len(attempts), len(winners), winners)
	}
	return winners[0]
}
