//go:build integration

package authz

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestBoundedBatchCheckAgainstOpenFGA(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	store := newModelV2IntegrationStore(t, ctx)
	resolver, err := NewOrganizationStoreResolver(store)
	if err != nil {
		t.Fatal(err)
	}
	checker, err := NewBoundedBatchChecker(resolver)
	if err != nil {
		t.Fatal(err)
	}

	orgID := OrgID("org:acme")
	organization := organizationResource(orgID)
	relation := modelV2Relation(t, "catalog.items.read", "catalog_item")
	var candidates []ResourceRef
	var tuples []Tuple
	for index := 0; index < MaxBatchCheckCandidates; index++ {
		resource := ResourceRef{OrgID: orgID, Kind: "catalog_item", ID: fmt.Sprintf("batch-%03d", index)}
		candidates = append(candidates, resource)
		edge, err := (PublicationEdge{Resource: resource, Parent: organization}).Tuple()
		if err != nil {
			t.Fatal(err)
		}
		tuples = append(tuples, edge)
		if index%3 == 0 {
			tuples = append(tuples, Tuple{User: "user:batch", Relation: "allow_" + relation, Object: modelV2Object(t, resource)})
		}
		if index%10 == 0 || index%3 == 1 {
			tuples = append(tuples, Tuple{User: "user:batch", Relation: "deny_" + relation, Object: modelV2Object(t, resource)})
		}
	}
	writeModelV2Tuples(t, ctx, store, tuples)

	for _, size := range []int{1, BatchCheckChunkSize, MaxBatchCheckCandidates} {
		t.Run(fmt.Sprintf("candidates-%d", size), func(t *testing.T) {
			decisions, err := checker.BatchCheck(ctx, BatchCheckRequest{
				OrgID: orgID, Subject: Subject{OrgID: orgID, UserID: "batch"}, Action: "catalog.items.read", ResourceKind: "catalog_item", Candidates: candidates[:size],
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(decisions) != size {
				t.Fatalf("decision count = %d, want %d", len(decisions), size)
			}
			for index, decision := range decisions {
				want := index%3 == 0 && index%10 != 0
				if decision.Resource.ID != candidates[index].ID || decision.Allowed != want {
					t.Fatalf("decision %d = %+v, want allowed=%t", index, decision, want)
				}
				if size == MaxBatchCheckCandidates {
					checkModelV2(t, ctx, store, "user:batch", relation, modelV2Object(t, candidates[index]), want)
				}
			}
		})
	}

	t.Run("inherited allows and explicit denies", func(t *testing.T) {
		var inheritedTuples []Tuple
		inheritedTuples = append(inheritedTuples, Tuple{User: "user:inherited-batch", Relation: "allow_" + relation, Object: modelV2Object(t, organization)})
		for index := 0; index < MaxBatchCheckCandidates; index += 20 {
			inheritedTuples = append(inheritedTuples, Tuple{User: "user:inherited-batch", Relation: "deny_" + relation, Object: modelV2Object(t, candidates[index])})
		}
		writeModelV2Tuples(t, ctx, store, inheritedTuples)
		decisions, err := checker.BatchCheck(ctx, BatchCheckRequest{
			OrgID: orgID, Subject: Subject{OrgID: orgID, UserID: "inherited-batch"}, Action: "catalog.items.read", ResourceKind: "catalog_item", Candidates: candidates,
		})
		if err != nil {
			t.Fatal(err)
		}
		for index, decision := range decisions {
			if want := index%20 != 0; decision.Allowed != want {
				t.Fatalf("inherited decision %d = %t, want %t", index, decision.Allowed, want)
			}
		}
	})

	t.Run("candidate 101 rejected", func(t *testing.T) {
		tooMany := append([]ResourceRef(nil), candidates...)
		tooMany = append(tooMany, ResourceRef{OrgID: orgID, Kind: "catalog_item", ID: "batch-100"})
		decisions, err := checker.BatchCheck(ctx, BatchCheckRequest{
			OrgID: orgID, Subject: Subject{OrgID: orgID, UserID: "batch"}, Action: "catalog.items.read", ResourceKind: "catalog_item", Candidates: tooMany,
		})
		if err == nil || decisions != nil {
			t.Fatalf("over-limit result = %+v, %v", decisions, err)
		}
	})

	t.Run("unpublished identity allow excluded before batch", func(t *testing.T) {
		unpublished := ResourceRef{OrgID: orgID, Kind: "catalog_item", ID: "batch-unpublished"}
		published := ResourceRef{OrgID: orgID, Kind: "catalog_item", ID: "batch-published"}
		publishedEdge, err := (PublicationEdge{Resource: published, Parent: organization}).Tuple()
		if err != nil {
			t.Fatal(err)
		}
		writeModelV2Tuples(t, ctx, store, []Tuple{
			{User: "user:batch-candidate", Relation: "allow_" + relation, Object: modelV2Object(t, unpublished)},
			{User: "user:batch-candidate", Relation: "allow_" + relation, Object: modelV2Object(t, published)},
			publishedEdge,
		})
		var filtered []ResourceRef
		for _, resource := range []ResourceRef{unpublished, published} {
			isPublished, err := store.Check(ctx, modelV2Object(t, organization), RelationParent, modelV2Object(t, resource))
			if err != nil {
				t.Fatal(err)
			}
			if isPublished {
				filtered = append(filtered, resource)
			}
		}
		if len(filtered) != 1 || filtered[0].ID != published.ID {
			t.Fatalf("filtered candidates = %+v", filtered)
		}
		decisions, err := checker.BatchCheck(ctx, BatchCheckRequest{
			OrgID: orgID, Subject: Subject{OrgID: orgID, UserID: "batch-candidate"}, Action: "catalog.items.read", ResourceKind: "catalog_item", Candidates: filtered,
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(decisions) != 1 || !decisions[0].Allowed || decisions[0].Resource.ID != published.ID {
			t.Fatalf("published decision = %+v", decisions)
		}
	})

	t.Run("sensitive action matches fresh direct checks", func(t *testing.T) {
		sensitiveAction, found := CanonicalActionRegistry().LookupAction("organization.admin")
		if !found || !sensitiveAction.Sensitive {
			t.Fatal("organization.admin must be registry-sensitive")
		}
		sensitiveRelation := modelV2Relation(t, sensitiveAction.ID, organization.Kind)
		sensitiveAllow := Tuple{User: "user:batch-sensitive", Relation: "allow_" + sensitiveRelation, Object: modelV2Object(t, organization)}
		writeModelV2Tuples(t, ctx, store, []Tuple{sensitiveAllow})
		request := BatchCheckRequest{
			OrgID: orgID, Subject: Subject{OrgID: orgID, UserID: "batch-sensitive"}, Action: Action(sensitiveAction.ID), ResourceKind: organization.Kind, Candidates: []ResourceRef{organization},
		}
		for _, want := range []bool{true, false} {
			decisions, err := checker.BatchCheck(ctx, request)
			if err != nil || len(decisions) != 1 || decisions[0].Allowed != want {
				t.Fatalf("sensitive BatchCheck = %+v, %v; want allowed=%t", decisions, err, want)
			}
			checkModelV2(t, ctx, store, "user:batch-sensitive", sensitiveRelation, modelV2Object(t, organization), want)
			if want {
				deleteModelV2Tuples(t, ctx, store, []Tuple{sensitiveAllow})
			}
		}
	})
}
