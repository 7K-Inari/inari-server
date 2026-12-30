package catalog

import (
	"context"
	"errors"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/capabilities"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/types"
)

func TestSemanticPublicationFailureReturnsNoPartialCandidates(t *testing.T) {
	first, err := iam.ProjectionResourceRef("org:a", "catalog_item", "global/first", iam.OwnershipPlatform)
	if err != nil {
		t.Fatal(err)
	}
	second, err := iam.ProjectionResourceRef("org:a", "catalog_item", "global/second", iam.OwnershipPlatform)
	if err != nil {
		t.Fatal(err)
	}
	candidates := []capabilities.SemanticCandidate{
		{Item: types.CatalogItem{ID: "global/first"}, Resource: first},
		{Item: types.CatalogItem{ID: "global/second"}, Resource: second},
	}
	checker := &fakePublicationChecker{published: func(_, resource authz.ResourceRef) (bool, error) {
		if resource == second {
			return false, errors.New("publication backend failed")
		}
		return true, nil
	}}
	service := &SemanticService{publication: checker}
	published, err := service.filterPublished(context.Background(), "org:a", nil, candidates)
	if err == nil || published != nil {
		t.Fatalf("published = %+v err = %v, want no partial candidates and backend error", published, err)
	}
}

func TestSemanticIdentityRejectsIncompleteAndUnexpectedDecisions(t *testing.T) {
	ref, err := iam.ProjectionResourceRef("org:a", "catalog_item", "global/item", iam.OwnershipPlatform)
	if err != nil {
		t.Fatal(err)
	}
	candidates := []capabilities.SemanticCandidate{{Item: types.CatalogItem{ID: "global/item"}, Resource: ref}}
	for _, test := range []struct {
		name  string
		batch func(authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error)
	}{
		{name: "backend error", batch: func(authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
			return nil, errors.New("OpenFGA unavailable")
		}},
		{name: "missing decision", batch: func(authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
			return nil, nil
		}},
		{name: "unexpected decision", batch: func(authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
			other, err := iam.ProjectionResourceRef("org:a", "catalog_item", "global/other", iam.OwnershipPlatform)
			if err != nil {
				t.Fatal(err)
			}
			return []authz.BatchCheckDecision{{Resource: other, Allowed: true}}, nil
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			authorizer := &fakeSemanticAuthorizer{batch: test.batch}
			service := &SemanticService{authorizer: authorizer}
			allowed, _, err := service.filterIdentity(context.Background(), authz.Subject{OrgID: "org:a", UserID: "user-a"}, "org:a", "catalog_item", candidates, 1)
			if err == nil || allowed != nil {
				t.Fatalf("allowed = %+v err = %v, want no partial authorized page", allowed, err)
			}
		})
	}
}

func TestPublicationParentCheckerRejectsCrossOrganizationRefs(t *testing.T) {
	store := &semanticCheckStore{model: authz.ModelV2Version, allowed: true}
	checker, err := NewOpenFGAPublicationChecker(store)
	if err != nil {
		t.Fatal(err)
	}
	published, err := checker.Published(context.Background(),
		authz.ResourceRef{OrgID: "org:a", Kind: "organization", ID: "a"},
		authz.ResourceRef{OrgID: "org:b", Kind: "catalog_item", ID: "item"})
	if err == nil || published || store.object != "" {
		t.Fatalf("cross-org publication check = %t, %v, object %q; want local rejection", published, err, store.object)
	}
}
