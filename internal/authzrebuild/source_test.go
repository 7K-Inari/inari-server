package authzrebuild

import (
	"context"
	"errors"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/types"
)

type relationalSourceFunc func(context.Context) (Snapshot, error)

func (f relationalSourceFunc) LoadPostgreSQL(ctx context.Context) (Snapshot, error) { return f(ctx) }

type fakeKeycloakReader struct {
	users      map[string][]*types.User
	admins     []string
	err        error
	groupCalls []string
}

func (f *fakeKeycloakReader) ListGroupMemberUsers(_ context.Context, path string) ([]*types.User, error) {
	f.groupCalls = append(f.groupCalls, path)
	if f.err != nil {
		return nil, f.err
	}
	return f.users[path], nil
}
func (f *fakeKeycloakReader) ListGroupMembers(context.Context, string) ([]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.admins, nil
}

func TestCompositeSourceLoadsRequiredKeycloakGroups(t *testing.T) {
	relational := Snapshot{
		Organizations: []Organization{{ID: "org:o", Status: "active"}},
		Teams: []authz.TeamGroupRef{
			{OrgID: "org:o", TeamID: "t1", GroupPath: "tenant-acme/admins"},
			{OrgID: "org:o", TeamID: "t2", GroupPath: "tenant-acme/viewers"},
		},
	}
	keycloak := &fakeKeycloakReader{
		users:  map[string][]*types.User{"tenant-acme/admins": {{ID: "u1"}, {ID: "u1"}, {ID: "u2"}}},
		admins: []string{"root"},
	}
	source := NewSource(relationalSourceFunc(func(context.Context) (Snapshot, error) { return relational, nil }), keycloak, "platform-admins")
	snapshot, err := source.LoadSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Memberships) != 3 || snapshot.Memberships[0].UserID != "u1" {
		t.Fatalf("memberships = %+v", snapshot.Memberships)
	}
	if len(snapshot.PlatformAdmins) != 1 || snapshot.PlatformAdmins[0] != "root" {
		t.Fatalf("platform admins = %v", snapshot.PlatformAdmins)
	}
	if len(keycloak.groupCalls) != 2 || keycloak.groupCalls[0] != "tenant-acme/admins" || keycloak.groupCalls[1] != "tenant-acme/viewers" {
		t.Fatalf("group calls = %v", keycloak.groupCalls)
	}
}

func TestCompositeSourceDoesNotTreatKeycloakFailureAsEmpty(t *testing.T) {
	relational := Snapshot{Teams: []authz.TeamGroupRef{{TeamID: "t1", GroupPath: "tenant-acme/admins"}}}
	keycloak := &fakeKeycloakReader{err: errors.New("keycloak down")}
	source := NewSource(relationalSourceFunc(func(context.Context) (Snapshot, error) { return relational, nil }), keycloak, "platform-admins")
	if _, err := source.LoadSnapshot(context.Background()); err == nil {
		t.Fatal("Keycloak failure must fail snapshot loading")
	}
}

func TestCompositeSourceRejectsTeamWithoutGroupPath(t *testing.T) {
	relational := Snapshot{
		Organizations: []Organization{{ID: "org:o", Status: "active"}},
		Teams:         []authz.TeamGroupRef{{OrgID: "org:o", TeamID: "t1"}},
	}
	keycloak := &fakeKeycloakReader{}
	source := NewSource(relationalSourceFunc(func(context.Context) (Snapshot, error) { return relational, nil }), keycloak, "platform-admins")
	if _, err := source.LoadSnapshot(context.Background()); err == nil {
		t.Fatal("missing group path must fail rather than rebuild the team as empty")
	}
	if len(keycloak.groupCalls) != 0 {
		t.Fatalf("group calls = %v, want no membership lookup for an invalid path", keycloak.groupCalls)
	}
}
