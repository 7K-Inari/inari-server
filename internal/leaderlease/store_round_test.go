package leaderlease

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"testing"
	"time"
)

type storeAcquireAttempt struct {
	contestant int
	holder     string
	acquired   bool
	err        error
}

// collectStoreAcquireRound runs one store-level acquisition attempt per
// contestant and drains every result. In particular, it never converts a
// store grant into a context error or stops reading after the first grant.
func collectStoreAcquireRound(t *testing.T, ctx context.Context, stores []store, name, roundID string, ttl time.Duration) []storeAcquireAttempt {
	t.Helper()
	if len(stores) == 0 {
		t.Fatal("acquire round requires at least one contestant")
	}

	results := make(chan storeAcquireAttempt, len(stores))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, s := range stores {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			holder := fmt.Sprintf("%s-contestant-%d", roundID, i)
			acquired, err := s.acquire(ctx, name, holder, ttl)
			results <- storeAcquireAttempt{contestant: i, holder: holder, acquired: acquired, err: err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	attempts := make([]storeAcquireAttempt, 0, len(stores))
	for attempt := range results {
		attempts = append(attempts, attempt)
	}
	sort.Slice(attempts, func(i, j int) bool { return attempts[i].contestant < attempts[j].contestant })
	if len(attempts) != len(stores) {
		t.Fatalf("recorded %d attempts for %d contestants", len(attempts), len(stores))
	}
	for i, attempt := range attempts {
		if attempt.contestant != i {
			t.Fatalf("missing or duplicate attempt for contestant %d: %+v", i, attempt)
		}
	}
	return attempts
}

func TestStoreAcquireRoundDrainsGrantsAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := newFakeStore()
	first.beforeAcquire = cancel
	second := newFakeStore()

	attempts := collectStoreAcquireRound(t, ctx, []store{first, second}, "cancellation-sensitivity", "cancellation-round", time.Minute)
	if ctx.Err() == nil {
		t.Fatal("test setup did not cancel the acquisition context")
	}
	grants := 0
	for _, attempt := range attempts {
		if attempt.err != nil {
			t.Fatalf("contestant %d: %v", attempt.contestant, attempt.err)
		}
		if attempt.acquired {
			grants++
		}
	}
	if grants != 2 {
		t.Fatalf("collector erased a store grant on cancellation: got %d grants, want 2; attempts=%+v", grants, attempts)
	}
}
