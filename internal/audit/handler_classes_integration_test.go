//go:build integration

package audit_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/eventbus/eventbustest"
	"github.com/7K-Inari/inari-server/internal/types"
)

type setAuthzStore struct {
	mu     sync.Mutex
	tuples map[string]authz.Tuple
}

func newSetAuthzStore() *setAuthzStore { return &setAuthzStore{tuples: map[string]authz.Tuple{}} }
func authzKey(tuple authz.Tuple) string {
	return tuple.User + "|" + tuple.Relation + "|" + tuple.Object
}
func (s *setAuthzStore) Check(context.Context, string, string, string) (bool, error) {
	return false, nil
}
func (s *setAuthzStore) ListObjects(context.Context, string, string, string) ([]string, error) {
	return nil, nil
}
func (s *setAuthzStore) ReadTuples(_ context.Context, object, relation string) ([]authz.Tuple, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []authz.Tuple
	for _, tuple := range s.tuples {
		if tuple.Object == object && tuple.Relation == relation {
			out = append(out, tuple)
		}
	}
	return out, nil
}
func (s *setAuthzStore) WriteTuples(_ context.Context, tuples []authz.Tuple) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, tuple := range tuples {
		s.tuples[authzKey(tuple)] = tuple
	}
	return nil
}
func (s *setAuthzStore) DeleteTuples(_ context.Context, tuples []authz.Tuple) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, tuple := range tuples {
		delete(s.tuples, authzKey(tuple))
	}
	return nil
}
func (s *setAuthzStore) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.tuples)
}

func TestTupleWriterCrashAndReplayConverges(t *testing.T) {
	ctx := context.Background()
	database := workerDB(t)
	store := newSetAuthzStore()
	handler := audit.Named("authz-tuple-writer", authz.NewTupleWriter(store))
	id := appendWorkerEvent(t, ctx, database, types.EventClusterCreated, types.ClusterPayload{OrgID: "org:1", ClusterID: "cluster:1"})
	if _, err := eventbustest.CrashBeforeOutcome(ctx, database, handler); err != nil {
		t.Fatal(err)
	}
	if store.len() != 1 {
		t.Fatalf("crash setup tuples = %d, want 1", store.len())
	}
	dispatcher := eventbustest.Dispatcher(t, database, time.Millisecond, handler)
	if err := eventbustest.DispatchOnce(ctx, dispatcher); err != nil {
		t.Fatal(err)
	}
	if store.len() != 1 {
		t.Fatalf("crash redelivery duplicated tuples: %+v", store.tuples)
	}
	result, err := dispatcher.Replay(ctx, audit.ReplayRequest{EventIDs: []int64{id}, Limit: 1})
	if err != nil || result.Requeued != 1 {
		t.Fatalf("explicit replay = %+v, %v", result, err)
	}
	if err := eventbustest.DispatchOnce(ctx, dispatcher); err != nil {
		t.Fatal(err)
	}
	if store.len() != 1 {
		t.Fatalf("explicit replay duplicated tuples: %+v", store.tuples)
	}
}
