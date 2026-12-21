package authz

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/7K-Inari/inari-server/internal/types"
)

// Team deletion reads membership directly from OpenFGA because the relational
// team and membership rows have already been cascaded away.
func TestTupleWriterTeamDeletedRetractsMembers(t *testing.T) {
	st := &syncStore{existing: []Tuple{
		{User: "user:u1", Relation: RelationMember, Object: "team:t9"},
		{User: "user:u2", Relation: RelationMember, Object: "team:t9"},
		{User: "user:other", Relation: RelationMember, Object: "team:other"},
	}}
	w := NewTupleWriter(st)
	ev := event(t, types.EventTeamDeleted, types.TeamCreatedPayload{OrgID: "org:1", TeamID: "t9"})
	if err := w.Handle(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	if len(st.deleted) != 2 {
		t.Fatalf("deleted = %+v, want both deleted-team memberships", st.deleted)
	}
	for _, tuple := range st.deleted {
		if tuple.Object != "team:t9" || tuple.Relation != RelationMember {
			t.Errorf("unexpected deletion %+v", tuple)
		}
	}
}

type deleteBatchLimitedStore struct {
	syncStore
	deleteBatches int
}

func (s *deleteBatchLimitedStore) DeleteTuples(ctx context.Context, tuples []Tuple) error {
	if len(tuples) > 100 {
		return fmt.Errorf("delete batch has %d tuples, maximum is 100", len(tuples))
	}
	s.deleteBatches++
	return s.syncStore.DeleteTuples(ctx, tuples)
}

func TestTupleWriterTeamDeletedBatchesMemberRetraction(t *testing.T) {
	st := &deleteBatchLimitedStore{}
	for i := 0; i < 101; i++ {
		st.existing = append(st.existing, Tuple{
			User: UserObject(fmt.Sprintf("u-%03d", i)), Relation: RelationMember, Object: TeamObject("team-large"),
		})
	}
	w := NewTupleWriter(st)
	ev := event(t, types.EventTeamDeleted, types.TeamCreatedPayload{OrgID: "org:1", TeamID: "team-large"})
	if err := w.Handle(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	if len(st.deleted) != 101 || st.deleteBatches != 2 {
		t.Fatalf("deleted = %d in %d batches, want 101 in 2 batches", len(st.deleted), st.deleteBatches)
	}
}

func TestTupleWriterRetractsDeletedParentEdges(t *testing.T) {
	for _, tc := range []struct {
		name      string
		eventType string
		payload   any
		want      Tuple
	}{
		{name: "cluster deleted", eventType: types.EventClusterDeleted, payload: types.ClusterPayload{OrgID: "org:1", ClusterID: "cluster:c1"}, want: Tuple{User: "organization:1", Relation: RelationParent, Object: "cluster:c1"}},
		{name: "cluster decommissioned", eventType: types.EventClusterDecommissioned, payload: types.ClusterPayload{OrgID: "org:1", ClusterID: "cluster:c1"}, want: Tuple{User: "organization:1", Relation: RelationParent, Object: "cluster:c1"}},
		{name: "instance deleted", eventType: types.EventInstanceDeleted, payload: types.InstancePayload{OrgID: "org:1", InstanceID: "i1", ClusterID: "cluster:c1"}, want: Tuple{User: "cluster:c1", Relation: RelationParent, Object: "resource_instance:i1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := &syncStore{}
			w := NewTupleWriter(st)
			if err := w.Handle(context.Background(), event(t, tc.eventType, tc.payload)); err != nil {
				t.Fatal(err)
			}
			if len(st.deleted) != 1 || st.deleted[0] != tc.want {
				t.Fatalf("deleted = %+v, want %+v", st.deleted, tc.want)
			}
		})
	}
}

func TestTupleWriterRejectsUnknownRolePermission(t *testing.T) {
	w := NewTupleWriter(&syncStore{})
	ev := event(t, types.EventTeamCreated, types.TeamCreatedPayload{OrgID: "org:1", TeamID: "t1", Permissions: []string{"retired.permission"}})
	if err := w.Handle(context.Background(), ev); err == nil {
		t.Fatal("unknown role permission must not be silently dropped")
	}
}

func TestTupleWriterRestoresSweptTuples(t *testing.T) {
	p := types.TenantDeletingPayload{
		OrgID: "org:1",
		Slug:  "acme",
		Teams: []types.TeamSeed{{TeamID: "team-1", Name: "core", Permissions: []string{"tenant.admin", "tenant.read"}}},
		Members: []types.MembershipPayload{
			{OrgID: "org:1", TeamID: "team-1", UserID: "user-1", RoleID: "r-admin"},
		},
		Objects: map[string][]string{"cluster": {"clu-1"}},
	}
	payload, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	st := &syncStore{}
	w := NewTupleWriter(st)

	if err := w.Handle(context.Background(), &types.OutboxEvent{EventType: types.EventTenantDeleting, Payload: payload}); err != nil {
		t.Fatalf("deleting: %v", err)
	}
	if err := w.Handle(context.Background(), &types.OutboxEvent{EventType: types.EventTenantRestored, Payload: payload}); err != nil {
		t.Fatalf("restored: %v", err)
	}
	if len(st.deleted) == 0 {
		t.Fatal("tenant.deleting wrote no delete tuples")
	}
	if len(st.written) != len(st.deleted) {
		t.Fatalf("restored %d tuples, sweep deleted %d — restore must re-seed the full snapshot", len(st.written), len(st.deleted))
	}
	want := map[Tuple]bool{}
	for _, tup := range st.deleted {
		want[tup] = true
	}
	for _, tup := range st.written {
		if !want[tup] {
			t.Errorf("restored tuple %+v was not in the swept set", tup)
		}
	}
	for _, et := range w.EventTypes() {
		if et == types.EventTenantRestored {
			return
		}
	}
	t.Error("tenant.restored not registered in EventTypes")
}
