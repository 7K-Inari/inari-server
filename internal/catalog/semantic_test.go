package catalog

import (
	"context"
	"errors"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
)

type semanticCheckStore struct {
	model   string
	allowed bool
	err     error
	user    string
	rel     string
	object  string
}

func (s *semanticCheckStore) Check(_ context.Context, user, relation, object string) (bool, error) {
	s.user, s.rel, s.object = user, relation, object
	return s.allowed, s.err
}

func (s *semanticCheckStore) AuthorizationModelVersion() string { return s.model }

func TestOpenFGAPublicationCheckerReadsOnlyCanonicalParentEdge(t *testing.T) {
	store := &semanticCheckStore{model: authz.ModelV2Version, allowed: true}
	checker, err := NewOpenFGAPublicationChecker(store)
	if err != nil {
		t.Fatal(err)
	}
	parent := authz.ResourceRef{OrgID: "org:a", Kind: "organization", ID: "a"}
	resource := authz.ResourceRef{OrgID: "org:a", Kind: "catalog_item", ID: "scoped-item"}
	published, err := checker.Published(context.Background(), parent, resource)
	if err != nil {
		t.Fatal(err)
	}
	if !published {
		t.Fatal("existing final parent edge was not published")
	}
	if store.user != "organization:a" || store.rel != authz.RelationParent || store.object != "catalog_item:scoped-item" {
		t.Fatalf("raw store call = %s %s %s", store.user, store.rel, store.object)
	}
}

func TestOpenFGAPublicationCheckerRejectsLegacyAndStoreFailures(t *testing.T) {
	if _, err := NewOpenFGAPublicationChecker(&semanticCheckStore{model: authz.ModelV1Version}); err == nil {
		t.Fatal("legacy publication store was accepted")
	}
	store := &semanticCheckStore{model: authz.ModelV2Version, allowed: true, err: errors.New("backend unavailable")}
	checker, err := NewOpenFGAPublicationChecker(store)
	if err != nil {
		t.Fatal(err)
	}
	published, err := checker.Published(context.Background(),
		authz.ResourceRef{OrgID: "org:a", Kind: "organization", ID: "a"},
		authz.ResourceRef{OrgID: "org:a", Kind: "template", ID: "scoped-template"})
	if err == nil || published {
		t.Fatalf("backend failure returned published=%t err=%v, want fail closed", published, err)
	}
}

type fakeSemanticAuthorizer struct {
	check   func(authz.CheckRequest) (bool, error)
	batch   func(authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error)
	checks  []authz.CheckRequest
	batches []authz.BatchCheckRequest
}

func (a *fakeSemanticAuthorizer) Check(_ context.Context, request authz.CheckRequest) (bool, error) {
	a.checks = append(a.checks, request)
	if a.check == nil {
		return false, nil
	}
	return a.check(request)
}

func (a *fakeSemanticAuthorizer) BatchCheck(_ context.Context, request authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
	a.batches = append(a.batches, request)
	if a.batch == nil {
		return nil, nil
	}
	return a.batch(request)
}

type fakePublicationChecker struct {
	published func(parent, resource authz.ResourceRef) (bool, error)
	calls     [][2]authz.ResourceRef
}

func (c *fakePublicationChecker) Published(_ context.Context, parent, resource authz.ResourceRef) (bool, error) {
	c.calls = append(c.calls, [2]authz.ResourceRef{parent, resource})
	if c.published == nil {
		return false, nil
	}
	return c.published(parent, resource)
}
