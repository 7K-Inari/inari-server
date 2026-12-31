package authz

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/7K-Inari/inari-server/internal/types"
)

type fakeStore struct {
	written []Tuple
	deleted []Tuple
	checks  map[string]bool
}

func (f *fakeStore) Check(_ context.Context, user, relation, object string) (bool, error) {
	return f.checks[user+"|"+relation+"|"+object], nil
}
func (f *fakeStore) ListObjects(context.Context, string, string, string) ([]string, error) {
	return nil, nil
}
func (f *fakeStore) ReadTuples(context.Context, string, string) ([]Tuple, error) {
	return nil, nil
}
func (f *fakeStore) WriteTuples(_ context.Context, t []Tuple) error {
	f.written = append(f.written, t...)
	return nil
}
func (f *fakeStore) DeleteTuples(_ context.Context, t []Tuple) error {
	f.deleted = append(f.deleted, t...)
	return nil
}

func event(t *testing.T, typ string, payload any) *types.OutboxEvent {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return &types.OutboxEvent{EventType: typ, Payload: raw}
}

func TestAuthorizerDelegates(t *testing.T) {
	fs := &fakeStore{checks: map[string]bool{"user:u1|viewer|organization:org:1": true}}
	a := NewAuthorizer(fs)
	ok, err := a.Check(context.Background(), "user:u1", "viewer", "organization:org:1")
	if err != nil || !ok {
		t.Errorf("Check = %v, %v", ok, err)
	}
	ok, _ = a.Check(context.Background(), "user:u2", "admin", "organization:org:1")
	if ok {
		t.Error("expected deny")
	}
}

func TestPlatformModelShape(t *testing.T) {
	m := ModelV1()
	var found bool
	for _, td := range m.TypeDefinitions {
		if td.Type != TypePlatform {
			continue
		}
		found = true
		rels := *td.Relations
		if _, ok := rels[RelationSuperuser]; !ok {
			t.Error("platform: missing superuser relation")
		}
		if _, ok := rels[RelationOrgCreator]; !ok {
			t.Error("platform: missing org_creator relation")
		}
		uc := *rels[RelationOrgCreator].Union
		if len(uc.Child) != 2 {
			t.Errorf("org_creator should be direct or computed superuser, got %d children", len(uc.Child))
		}
	}
	if !found {
		t.Error("platform type not found in ModelV1")
	}
}

func TestPlatformConstants(t *testing.T) {
	if ObjectPlatform != "platform:inari" {
		t.Errorf("ObjectPlatform = %q, want platform:inari", ObjectPlatform)
	}
	if RelationSuperuser != "superuser" || RelationOrgCreator != "org_creator" {
		t.Errorf("relations = %q/%q", RelationSuperuser, RelationOrgCreator)
	}
}

func TestPlatformCheckNoTuplesDenies(t *testing.T) {
	fs := &fakeStore{checks: map[string]bool{}}
	a := NewAuthorizer(fs)
	for _, rel := range []string{RelationOrgCreator, RelationSuperuser} {
		ok, err := a.Check(context.Background(), UserObject("u1"), rel, ObjectPlatform)
		if err != nil {
			t.Fatalf("Check %s: %v", rel, err)
		}
		if ok {
			t.Errorf("expected deny for %s with no tuples", rel)
		}
	}
}

func TestPlatformCheckWithTupleAllows(t *testing.T) {
	fs := &fakeStore{checks: map[string]bool{
		"user:u1|org_creator|platform:inari": true,
		"user:u2|superuser|platform:inari":   true,
	}}
	a := NewAuthorizer(fs)
	ok, err := a.Check(context.Background(), "user:u1", RelationOrgCreator, ObjectPlatform)
	if err != nil || !ok {
		t.Errorf("Check org_creator = %v, %v; want true, nil", ok, err)
	}
	ok, err = a.Check(context.Background(), "user:u2", RelationSuperuser, ObjectPlatform)
	if err != nil || !ok {
		t.Errorf("Check superuser = %v, %v; want true, nil", ok, err)
	}
}
