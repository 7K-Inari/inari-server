package authz

import (
	"context"
	"errors"
	"testing"

	"github.com/7K-Inari/inari-server/internal/types"
)

// pathUserLister fakes Keycloak group membership (full profiles) keyed by path.
type pathUserLister struct {
	byPath map[string][]*types.User
	errs   map[string]error
	calls  map[string]int
}

func (f *pathUserLister) ListGroupMemberUsers(_ context.Context, path string) ([]*types.User, error) {
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	f.calls[path]++
	if err := f.errs[path]; err != nil {
		return nil, err
	}
	return f.byPath[path], nil
}

func idUsers(ids ...string) []*types.User {
	out := make([]*types.User, 0, len(ids))
	for _, id := range ids {
		out = append(out, &types.User{ID: id})
	}
	return out
}

type fakeTeamGroupLister struct{ groups []TeamGroupRef }

func (f *fakeTeamGroupLister) ListTeamGroups(context.Context) ([]TeamGroupRef, error) {
	return f.groups, nil
}

type projectedCall struct {
	ref     TeamGroupRef
	members []*types.User
}

type fakeProjector struct {
	calls []projectedCall
	errs  map[string]error
}

func (f *fakeProjector) SyncTeamMembers(_ context.Context, ref TeamGroupRef, members []*types.User) error {
	f.calls = append(f.calls, projectedCall{ref: ref, members: members})
	return f.errs[ref.GroupPath]
}

func TestPureOrgTeamSyncProjectsMembersWithoutOpenFGAWriter(t *testing.T) {
	members := []*types.User{{ID: "u1", Email: "a@example.com", DisplayName: "A"}, {ID: "u2", Email: "b@example.com"}}
	lister := &pathUserLister{byPath: map[string][]*types.User{"tenant-acme/members": members}}
	projector := &fakeProjector{}
	syncer := NewPureOrgTeamSync(lister, &fakeTeamGroupLister{groups: []TeamGroupRef{{
		TeamID: "t1", OrgID: "org:1", RoleID: "r-viewer", GroupPath: "tenant-acme/members",
	}}}, projector)
	if err := syncer.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(projector.calls) != 1 {
		t.Fatalf("projection calls = %d, want 1", len(projector.calls))
	}
	call := projector.calls[0]
	if call.ref.TeamID != "t1" || call.ref.OrgID != "org:1" || call.ref.RoleID != "r-viewer" {
		t.Errorf("projected ref = %+v", call.ref)
	}
	if len(call.members) != 2 || call.members[0].ID != "u1" || call.members[1].ID != "u2" {
		t.Errorf("projected members = %+v", call.members)
	}
	if got := lister.calls["tenant-acme/members"]; got != 1 {
		t.Errorf("Keycloak reads = %d, want 1", got)
	}
}

func TestOrgTeamSyncProjectsEveryTenant(t *testing.T) {
	projector := &fakeProjector{}
	syncer := NewPureOrgTeamSync(&pathUserLister{byPath: map[string][]*types.User{
		"tenant-acme/members":    idUsers("u1"),
		"tenant-acme/developers": idUsers("u1", "u2"),
		"tenant-globex/members":  {},
	}}, &fakeTeamGroupLister{groups: []TeamGroupRef{
		{TeamID: "ta1", OrgID: "org:a", GroupPath: "tenant-acme/members"},
		{TeamID: "ta2", OrgID: "org:a", GroupPath: "tenant-acme/developers"},
		{TeamID: "tb", OrgID: "org:b", GroupPath: "tenant-globex/members"},
	}}, projector)
	if err := syncer.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(projector.calls) != 3 {
		t.Fatalf("projection calls = %+v, want all three teams", projector.calls)
	}
	if projector.calls[2].ref.OrgID != "org:b" || len(projector.calls[2].members) != 0 {
		t.Errorf("org B projection = %+v", projector.calls[2])
	}
}

func TestOrgTeamSyncGroupErrorIsolation(t *testing.T) {
	projector := &fakeProjector{}
	syncer := NewPureOrgTeamSync(&pathUserLister{
		byPath: map[string][]*types.User{"tenant-globex/members": idUsers("u9")},
		errs:   map[string]error{"tenant-acme/members": errors.New("keycloak down")},
	}, &fakeTeamGroupLister{groups: []TeamGroupRef{
		{TeamID: "ta", GroupPath: "tenant-acme/members"},
		{TeamID: "tb", GroupPath: "tenant-globex/members"},
	}}, projector)
	if err := syncer.SyncOnce(context.Background()); err == nil {
		t.Fatal("SyncOnce: want joined error for the failing group")
	}
	if len(projector.calls) != 1 || projector.calls[0].ref.TeamID != "tb" {
		t.Errorf("healthy group was not projected: %+v", projector.calls)
	}
}

func TestOrgTeamSyncSkipsEmptyGroupPath(t *testing.T) {
	projector := &fakeProjector{}
	syncer := NewPureOrgTeamSync(&pathUserLister{}, &fakeTeamGroupLister{groups: []TeamGroupRef{{TeamID: "t1"}}}, projector)
	if err := syncer.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(projector.calls) != 0 {
		t.Errorf("projector calls = %+v, want none", projector.calls)
	}
}

func TestOrgTeamSyncRunZeroInterval(t *testing.T) {
	projector := &fakeProjector{}
	syncer := NewPureOrgTeamSync(&pathUserLister{byPath: map[string][]*types.User{"tenant-acme/members": idUsers("u1")}},
		&fakeTeamGroupLister{groups: []TeamGroupRef{{TeamID: "t1", GroupPath: "tenant-acme/members"}}}, projector)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		syncer.Run(ctx, 0)
		close(done)
	}()
	cancel()
	<-done
	if len(projector.calls) != 1 {
		t.Errorf("initial projection calls = %d, want 1", len(projector.calls))
	}
}

func TestOrgTeamSyncProjectionErrorIsolation(t *testing.T) {
	projector := &fakeProjector{errs: map[string]error{"tenant-acme/members": errors.New("db down")}}
	syncer := NewPureOrgTeamSync(&pathUserLister{byPath: map[string][]*types.User{
		"tenant-acme/members":   idUsers("u1"),
		"tenant-globex/members": idUsers("u2"),
	}}, &fakeTeamGroupLister{groups: []TeamGroupRef{
		{TeamID: "ta", GroupPath: "tenant-acme/members"},
		{TeamID: "tb", GroupPath: "tenant-globex/members"},
	}}, projector)
	if err := syncer.SyncOnce(context.Background()); err == nil {
		t.Fatal("SyncOnce: want joined error for the failing projection")
	}
	if len(projector.calls) != 2 {
		t.Errorf("projector calls = %d, want both groups attempted", len(projector.calls))
	}
}
