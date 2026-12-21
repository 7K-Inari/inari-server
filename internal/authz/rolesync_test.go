package authz

import (
	"context"
	"fmt"
	"testing"
)

// recordingStore is an in-memory Store for reconciler tests.
type recordingStore struct {
	tuples  map[string]bool // user|relation|object
	readErr map[string]error
}

func newRecordingStore() *recordingStore {
	return &recordingStore{tuples: map[string]bool{}, readErr: map[string]error{}}
}

func key(u, r, o string) string { return u + "|" + r + "|" + o }

func (s *recordingStore) Check(context.Context, string, string, string) (bool, error) {
	return false, nil
}
func (s *recordingStore) ListObjects(context.Context, string, string, string) ([]string, error) {
	return nil, nil
}
func (s *recordingStore) ReadTuples(_ context.Context, object, relation string) ([]Tuple, error) {
	if err, ok := s.readErr[relation]; ok {
		return nil, err
	}
	var out []Tuple
	for k := range s.tuples {
		parts := split3(k)
		if parts[2] == object && parts[1] == relation {
			out = append(out, Tuple{User: parts[0], Relation: parts[1], Object: parts[2]})
		}
	}
	return out, nil
}
func split3(k string) [3]string {
	var out [3]string
	idx := 0
	start := 0
	for i := 0; i < len(k) && idx < 2; i++ {
		if k[i] == '|' {
			out[idx] = k[start:i]
			idx++
			start = i + 1
		}
	}
	out[2] = k[start:]
	return out
}
func (s *recordingStore) WriteTuples(_ context.Context, tuples []Tuple) error {
	for _, t := range tuples {
		s.tuples[key(t.User, t.Relation, t.Object)] = true
	}
	return nil
}
func (s *recordingStore) DeleteTuples(_ context.Context, tuples []Tuple) error {
	for _, t := range tuples {
		delete(s.tuples, key(t.User, t.Relation, t.Object))
	}
	return nil
}

func refs(refs ...TeamGroupRef) TeamGroupLister {
	return TeamGroupListerFunc(func(context.Context) ([]TeamGroupRef, error) { return refs, nil })
}

type roleScopeLister struct{ scope RoleScope }

func (f roleScopeLister) ListRoleScope(context.Context) (RoleScope, error) {
	return f.scope, nil
}
func (f roleScopeLister) ListTeamGroups(context.Context) ([]TeamGroupRef, error) {
	return f.scope.Teams, nil
}

func TestOrgRoleSyncPopulatesAndConverges(t *testing.T) {
	store := newRecordingStore()
	// Drift: a stale tuple for a team that no longer grants the permission,
	// and a legacy-relation tuple from before the model swap.
	store.tuples[key("team:t-old#member", "tenant_read", "organization:1")] = true
	store.tuples[key("team:t1#member", "admin", "organization:1")] = true

	s := NewOrgRoleSync(store, refs(
		TeamGroupRef{TeamID: "t1", OrgID: "org:1", RoleID: "r1", Permissions: []string{"tenant.read", "tenant.admin"}, GroupPath: "tenant-acme/admins"},
		TeamGroupRef{TeamID: "t2", OrgID: "org:1", RoleID: "r2", Permissions: []string{"tenant.read"}, GroupPath: "tenant-acme/devs"},
	))
	if err := s.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}
	// Desired tuples present.
	for _, want := range []string{
		key("team:t1#member", "tenant_read", "organization:1"),
		key("team:t1#member", "tenant_admin", "organization:1"),
		key("team:t2#member", "tenant_read", "organization:1"),
	} {
		if !store.tuples[want] {
			t.Errorf("missing desired tuple %s", want)
		}
	}
	// The current-model stale tuple is retracted. Retired relations are no
	// longer read or swept as a compatibility path.
	if store.tuples[key("team:t-old#member", "tenant_read", "organization:1")] {
		t.Error("stale current-model tuple should have been retracted")
	}
	if !store.tuples[key("team:t1#member", "admin", "organization:1")] {
		t.Error("retired relation must not be read or swept")
	}
	// Idempotent: second pass converges to a no-op.
	if err := s.SyncOnce(context.Background()); err != nil {
		t.Fatalf("second SyncOnce: %v", err)
	}
	if len(store.tuples) != 4 {
		t.Fatalf("tuples after second pass = %v, want 3 desired plus one unmanaged retired tuple", store.tuples)
	}
}

func TestOrgRoleSyncConvergesActiveOrganizationWithNoTeams(t *testing.T) {
	store := newRecordingStore()
	store.tuples[key("team:deleted#member", "tenant_read", "organization:empty")] = true
	lister := roleScopeLister{scope: RoleScope{
		Organizations: []string{"org:empty", "org:also-empty"},
	}}
	s := NewOrgRoleSync(store, lister)
	if err := s.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}
	if len(store.tuples) != 0 {
		t.Fatalf("empty active organizations were not converged: %+v", store.tuples)
	}
}

func TestOrgRoleSyncDoesNotReadRetiredRelations(t *testing.T) {
	store := newRecordingStore()
	for _, rel := range []string{"admin", "platform_engineer", "developer", "viewer"} {
		store.readErr[rel] = fmt.Errorf("read: relation %q not found in model", rel)
	}
	s := NewOrgRoleSync(store, refs(
		TeamGroupRef{TeamID: "t1", OrgID: "org:1", RoleID: "r1", Permissions: []string{"tenant.read"}, GroupPath: "p"},
	))
	if err := s.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce with relation-not-found legacy reads must succeed: %v", err)
	}
	if !store.tuples[key("team:t1#member", "tenant_read", "organization:1")] {
		t.Fatal("desired tuple not written")
	}
}

func TestOrgRoleSyncRejectsUnknownPermissionSlugs(t *testing.T) {
	store := newRecordingStore()
	s := NewOrgRoleSync(store, refs(
		TeamGroupRef{TeamID: "t1", OrgID: "org:1", RoleID: "r1", Permissions: []string{"tenant.read", "retired.slug"}, GroupPath: "p"},
	))
	if err := s.SyncOnce(context.Background()); err == nil {
		t.Fatal("unknown permission must fail the critical reconciliation")
	}
}
