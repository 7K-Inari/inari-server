package authzrebuild

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
)

type memorySnapshotStore struct {
	tuples       []authz.Tuple
	readErr      error
	writeErr     error
	deleteErr    error
	writes       int
	deletes      int
	readCalls    int
	maxBatch     int
	writeBatches int
}

func (s *memorySnapshotStore) Check(context.Context, string, string, string) (bool, error) {
	return false, nil
}
func (s *memorySnapshotStore) ListObjects(context.Context, string, string, string) ([]string, error) {
	return nil, nil
}
func (s *memorySnapshotStore) ReadTuples(_ context.Context, object, relation string) ([]authz.Tuple, error) {
	var out []authz.Tuple
	for _, tuple := range s.tuples {
		if tuple.Object == object && tuple.Relation == relation {
			out = append(out, tuple)
		}
	}
	return out, nil
}
func (s *memorySnapshotStore) ReadAllTuples(context.Context) ([]authz.Tuple, error) {
	s.readCalls++
	if s.readErr != nil {
		return nil, s.readErr
	}
	return append([]authz.Tuple(nil), s.tuples...), nil
}
func (s *memorySnapshotStore) WriteTuples(_ context.Context, tuples []authz.Tuple) error {
	s.writes += len(tuples)
	s.writeBatches++
	if len(tuples) > s.maxBatch {
		s.maxBatch = len(tuples)
	}
	if s.writeErr != nil {
		return s.writeErr
	}
	s.tuples = authz.CanonicalTuples(append(s.tuples, tuples...))
	return nil
}
func (s *memorySnapshotStore) DeleteTuples(_ context.Context, tuples []authz.Tuple) error {
	s.deletes += len(tuples)
	if s.deleteErr != nil {
		return s.deleteErr
	}
	remove := make(map[authz.Tuple]bool, len(tuples))
	for _, tuple := range tuples {
		remove[tuple] = true
	}
	var kept []authz.Tuple
	for _, tuple := range s.tuples {
		if !remove[tuple] {
			kept = append(kept, tuple)
		}
	}
	s.tuples = kept
	return nil
}

func rebuildFixture() Snapshot {
	return Snapshot{
		Organizations:  []Organization{{ID: "org:o", Status: "active"}},
		Teams:          []authz.TeamGroupRef{{OrgID: "org:o", TeamID: "team-1", Permissions: []string{authz.PermTenantRead}}},
		Memberships:    []TeamMembership{{TeamID: "team-1", UserID: "u1"}},
		PlatformAdmins: []string{"root"},
		Parents: []ParentRef{
			{ObjectType: authz.TypeCluster, ObjectID: "cluster:c1", OrgID: "org:o", State: "active"},
			{ObjectType: authz.TypeResourceTarget, ObjectID: "rt1", OrgID: "org:o"},
		},
		TargetGrants: []TargetGrant{{OrgID: "org:o", TargetID: "rt1", TeamID: "team-1", Relation: "view"}},
	}
}

func TestRebuildAndVerifyConvergesAndIsIdempotent(t *testing.T) {
	snapshot := rebuildFixture()
	store := &memorySnapshotStore{tuples: []authz.Tuple{
		{User: "team:deleted#member", Relation: authz.RelationTenantRead, Object: "organization:deleted"},
		{User: "user:stale", Relation: authz.RelationMember, Object: "team:deleted"},
	}}
	rebuilder := NewRebuilder(SourceFunc(func(context.Context) (Snapshot, error) { return snapshot, nil }), store)
	report, err := rebuilder.RebuildAndVerify(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !report.Verified || report.Added == 0 || report.Deleted != 2 {
		t.Fatalf("report = %+v", report)
	}
	second, err := rebuilder.RebuildAndVerify(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !second.Verified || second.Added != 0 || second.Deleted != 0 {
		t.Fatalf("second report = %+v", second)
	}
}

func TestRebuildPreservesBreakGlassAndOutOfScopeTuples(t *testing.T) {
	snapshot := rebuildFixture()
	superuser := authz.Tuple{User: "user:break-glass", Relation: authz.RelationSuperuser, Object: authz.ObjectPlatform}
	retired := authz.Tuple{User: "team:old#member", Relation: "admin", Object: "organization:old"}
	store := &memorySnapshotStore{tuples: []authz.Tuple{superuser, retired}}
	rebuilder := NewRebuilder(SourceFunc(func(context.Context) (Snapshot, error) { return snapshot, nil }), store)
	report, err := rebuilder.RebuildAndVerify(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if report.PreservedUnmanaged != 2 {
		t.Fatalf("preserved = %d, want 2", report.PreservedUnmanaged)
	}
	if !slices.Contains(store.tuples, superuser) || !slices.Contains(store.tuples, retired) {
		t.Fatalf("unmanaged tuples were removed: %+v", store.tuples)
	}
}

func TestRebuildBatchesLargeProjection(t *testing.T) {
	snapshot := Snapshot{Organizations: []Organization{{ID: "org:o", Status: "active"}}}
	for i := 0; i < 150; i++ {
		snapshot.Teams = append(snapshot.Teams, authz.TeamGroupRef{OrgID: "org:o", TeamID: fmt.Sprintf("team-%03d", i), Permissions: []string{authz.PermTenantRead}})
	}
	store := &memorySnapshotStore{}
	rebuilder := NewRebuilder(SourceFunc(func(context.Context) (Snapshot, error) { return snapshot, nil }), store)
	if _, err := rebuilder.RebuildAndVerify(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.writeBatches < 2 || store.maxBatch > 100 {
		t.Fatalf("batches = %d, max batch = %d", store.writeBatches, store.maxBatch)
	}
}

func TestRebuildDoesNotWriteOnSourceOrActualReadFailure(t *testing.T) {
	snapshot := rebuildFixture()
	sourceErr := errors.New("postgres down")
	rebuilder := NewRebuilder(SourceFunc(func(context.Context) (Snapshot, error) { return snapshot, sourceErr }), &memorySnapshotStore{})
	if _, err := rebuilder.RebuildAndVerify(context.Background()); err == nil {
		t.Fatal("source error must fail rebuild")
	}
	store := &memorySnapshotStore{readErr: errors.New("openfga down")}
	rebuilder = NewRebuilder(SourceFunc(func(context.Context) (Snapshot, error) { return snapshot, nil }), store)
	if _, err := rebuilder.RebuildAndVerify(context.Background()); err == nil {
		t.Fatal("actual read error must fail rebuild")
	}
	if store.writes != 0 || store.deletes != 0 {
		t.Fatalf("writes happened after failed reads: %+v", store)
	}
}

func TestRebuildReportsPartialWriteFailure(t *testing.T) {
	snapshot := rebuildFixture()
	store := &memorySnapshotStore{writeErr: errors.New("write failed")}
	rebuilder := NewRebuilder(SourceFunc(func(context.Context) (Snapshot, error) { return snapshot, nil }), store)
	report, err := rebuilder.RebuildAndVerify(context.Background())
	if err == nil || report.Verified {
		t.Fatalf("partial write was reported as success: report=%+v err=%v", report, err)
	}
}

func TestRebuildRejectsUnstableSourceSnapshot(t *testing.T) {
	snapshot := rebuildFixture()
	calls := 0
	source := SourceFunc(func(context.Context) (Snapshot, error) {
		calls++
		snapshot.Organizations = append(snapshot.Organizations, Organization{ID: fmt.Sprintf("org:changing-%d", calls), Status: "active"})
		return snapshot, nil
	})
	rebuilder := NewRebuilder(source, &memorySnapshotStore{})
	if _, err := rebuilder.RebuildAndVerify(context.Background()); err == nil {
		t.Fatal("changing source snapshots must not be certified")
	}
	if calls < 4 {
		t.Fatalf("source loads = %d, want bounded retry with A/B reads", calls)
	}
}

func TestVerifyDoesNotMutateOpenFGA(t *testing.T) {
	snapshot := rebuildFixture()
	store := &memorySnapshotStore{}
	rebuilder := NewRebuilder(SourceFunc(func(context.Context) (Snapshot, error) { return snapshot, nil }), store)
	if _, err := rebuilder.Verify(context.Background()); err == nil {
		t.Fatal("mismatch must fail verification")
	}
	if store.writes != 0 || store.deletes != 0 {
		t.Fatalf("verify mutated store: %+v", store)
	}
}
