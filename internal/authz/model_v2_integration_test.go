//go:build integration

package authz

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/openfga/go-sdk/client"
)

func modelV2IntegrationEndpoint(t testing.TB) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	endpoint, err := testutil.SharedOpenFGA(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	if !strings.HasPrefix(endpoint, "http://") && !strings.HasPrefix(endpoint, "https://") {
		endpoint = "http://" + endpoint
	}
	return endpoint
}

func newModelV2IntegrationStore(t testing.TB, ctx context.Context) *OpenFGAStore {
	t.Helper()
	if err := ValidateModelV2Release(); err != nil {
		t.Fatal(err)
	}
	sdk, err := client.NewSdkClient(&client.ClientConfiguration{ApiUrl: modelV2IntegrationEndpoint(t)})
	if err != nil {
		t.Fatal(err)
	}
	created, err := sdk.CreateStore(ctx).Body(client.ClientCreateStoreRequest{
		Name: fmt.Sprintf("model-v2-%d", time.Now().UnixNano()),
	}).Execute()
	if err != nil {
		t.Fatalf("create isolated V2 store: %v", err)
	}
	if err := sdk.SetStoreId(created.Id); err != nil {
		t.Fatal(err)
	}
	model, err := ModelV2()
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	createdModel, err := sdk.WriteAuthorizationModel(ctx).Body(model).Execute()
	if err != nil {
		t.Fatalf("write canonical V2 model: %v", err)
	}
	if err := sdk.SetAuthorizationModelId(createdModel.AuthorizationModelId); err != nil {
		t.Fatal(err)
	}
	readBack, err := sdk.ReadAuthorizationModel(ctx).Execute()
	if err != nil {
		t.Fatalf("read back canonical V2 model: %v", err)
	}
	if readBack.AuthorizationModel == nil {
		t.Fatal("V2 model read-back returned no model")
	}
	actualDigest, err := modelContentDigest(requestFromAuthorizationModel(*readBack.AuthorizationModel))
	if err != nil {
		t.Fatal(err)
	}
	goldenBytes, err := os.ReadFile("testdata/model-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var golden ModelExport
	if err := json.Unmarshal(goldenBytes, &golden); err != nil {
		t.Fatal(err)
	}
	if golden.Version != ModelV2Version || golden.SHA256 != actualDigest || ModelV2Version != "v2-sha256-"+actualDigest {
		t.Fatalf("V2 read-back digest = %s, golden = %s / %s", actualDigest, golden.Version, golden.SHA256)
	}
	t.Logf("V2 model write/read-back completed in %s; model ID %s; sha256 %s", time.Since(started), createdModel.AuthorizationModelId, actualDigest)
	return &OpenFGAStore{client: sdk, modelID: createdModel.AuthorizationModelId, modelVersion: ModelV2Version}
}

func modelV2Object(t testing.TB, resource ResourceRef) string {
	t.Helper()
	object, err := resource.OpenFGAObject()
	if err != nil {
		t.Fatal(err)
	}
	return object
}

func modelV2Relation(t testing.TB, action, resourceKind string) string {
	t.Helper()
	relation, err := CanonicalActionRegistry().IdentityRelation(action, resourceKind)
	if err != nil {
		t.Fatal(err)
	}
	return relation
}

func checkModelV2(t testing.TB, ctx context.Context, store *OpenFGAStore, user, relation, object string, want bool) {
	t.Helper()
	got, err := store.Check(ctx, user, relation, object)
	if err != nil {
		t.Fatalf("Check %s#%s@%s: %v", relation, user, object, err)
	}
	if got != want {
		t.Fatalf("Check %s#%s@%s = %t, want %t", relation, user, object, got, want)
	}
}

func writeModelV2Tuples(t testing.TB, ctx context.Context, store *OpenFGAStore, tuples []Tuple) {
	t.Helper()
	for start := 0; start < len(tuples); start += 100 {
		end := min(start+100, len(tuples))
		if err := store.WriteTuples(ctx, tuples[start:end]); err != nil {
			t.Fatalf("write V2 tuples %d-%d: %v", start, end, err)
		}
	}
}

func deleteModelV2Tuples(t testing.TB, ctx context.Context, store *OpenFGAStore, tuples []Tuple) {
	t.Helper()
	for start := 0; start < len(tuples); start += 100 {
		end := min(start+100, len(tuples))
		if err := store.DeleteTuples(ctx, tuples[start:end]); err != nil {
			t.Fatalf("delete V2 tuples %d-%d: %v", start, end, err)
		}
	}
}

func organizationResource(orgID string) ResourceRef {
	return ResourceRef{OrgID: orgID, Kind: "organization", ID: strings.TrimPrefix(orgID, "org:")}
}

func structuralParentTuple(t testing.TB, resource, parent ResourceRef) Tuple {
	t.Helper()
	return Tuple{User: modelV2Object(t, parent), Relation: RelationParent, Object: modelV2Object(t, resource)}
}

func TestModelV2CanonicalRelationsAgainstOpenFGA(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	store := newModelV2IntegrationStore(t, ctx)
	registry := CanonicalActionRegistry()
	orgID := "org:acme"
	alice := "user:alice"

	t.Run("every identity action and resource", func(t *testing.T) {
		checked := 0
		for actionIndex, action := range registry.Actions() {
			if action.Class != ActionClassIdentity {
				continue
			}
			for resourceIndex, resourceKind := range action.Resources {
				resource := ResourceRef{OrgID: orgID, Kind: resourceKind, ID: fmt.Sprintf("resource-%d-%d", actionIndex, resourceIndex)}
				other := ResourceRef{OrgID: orgID, Kind: resourceKind, ID: fmt.Sprintf("other-%d-%d", actionIndex, resourceIndex)}
				if resourceKind == "organization" {
					resource = organizationResource(orgID)
					other = organizationResource("org:other")
				}
				object := modelV2Object(t, resource)
				relation := modelV2Relation(t, action.ID, resourceKind)
				allow := Tuple{User: alice, Relation: "allow_" + relation, Object: object}
				deny := Tuple{User: alice, Relation: "deny_" + relation, Object: object}
				checkModelV2(t, ctx, store, alice, relation, object, false)
				writeModelV2Tuples(t, ctx, store, []Tuple{allow})
				checkModelV2(t, ctx, store, alice, relation, object, true)
				checkModelV2(t, ctx, store, "user:bob", relation, object, false)
				checkModelV2(t, ctx, store, alice, relation, modelV2Object(t, other), false)
				writeModelV2Tuples(t, ctx, store, []Tuple{deny})
				checkModelV2(t, ctx, store, alice, relation, object, false)
				deleteModelV2Tuples(t, ctx, store, []Tuple{deny})
				checkModelV2(t, ctx, store, alice, relation, object, true)
				checked++
			}
		}
		if checked != 71 {
			t.Fatalf("checked %d action/resource pairs, want 71", checked)
		}
	})

	t.Run("team direct user and multiple allows", func(t *testing.T) {
		resource := ResourceRef{OrgID: orgID, Kind: "catalog_item", ID: "team-item"}
		object := modelV2Object(t, resource)
		relation := modelV2Relation(t, "catalog.items.read", resource.Kind)
		allow := "allow_" + relation
		deny := Tuple{User: alice, Relation: "deny_" + relation, Object: object}
		writeModelV2Tuples(t, ctx, store, []Tuple{
			{User: alice, Relation: RelationMember, Object: "team:catalog-readers"},
			{User: "team:catalog-readers#member", Relation: allow, Object: object},
			{User: alice, Relation: allow, Object: object},
		})
		checkModelV2(t, ctx, store, alice, relation, object, true)
		writeModelV2Tuples(t, ctx, store, []Tuple{deny})
		checkModelV2(t, ctx, store, alice, relation, object, false)
		deleteModelV2Tuples(t, ctx, store, []Tuple{deny})
		checkModelV2(t, ctx, store, alice, relation, object, true)
	})

	t.Run("inherited organization grant and future resource", func(t *testing.T) {
		relation := modelV2Relation(t, "catalog.items.read", "catalog_item")
		organization := organizationResource(orgID)
		orgObject := modelV2Object(t, organization)
		orgAllow := Tuple{User: "user:inherited", Relation: "allow_" + relation, Object: orgObject}
		orgDeny := Tuple{User: "user:inherited", Relation: "deny_" + relation, Object: orgObject}
		existing := ResourceRef{OrgID: orgID, Kind: "catalog_item", ID: "existing-item"}
		future := ResourceRef{OrgID: orgID, Kind: "catalog_item", ID: "future-item"}
		existingEdge, err := (PublicationEdge{Resource: existing, Parent: organization}).Tuple()
		if err != nil {
			t.Fatal(err)
		}
		futureEdge, err := (PublicationEdge{Resource: future, Parent: organization}).Tuple()
		if err != nil {
			t.Fatal(err)
		}
		writeModelV2Tuples(t, ctx, store, []Tuple{orgAllow, existingEdge})
		checkModelV2(t, ctx, store, "user:inherited", relation, modelV2Object(t, existing), true)
		checkModelV2(t, ctx, store, "user:inherited", relation, modelV2Object(t, future), false)
		writeModelV2Tuples(t, ctx, store, []Tuple{futureEdge})
		checkModelV2(t, ctx, store, "user:inherited", relation, modelV2Object(t, future), true)
		directAllow := Tuple{User: "user:inherited", Relation: "allow_" + relation, Object: modelV2Object(t, future)}
		writeModelV2Tuples(t, ctx, store, []Tuple{directAllow, orgDeny})
		checkModelV2(t, ctx, store, "user:inherited", relation, modelV2Object(t, existing), false)
		checkModelV2(t, ctx, store, "user:inherited", relation, modelV2Object(t, future), false)
		deleteModelV2Tuples(t, ctx, store, []Tuple{orgDeny})
		checkModelV2(t, ctx, store, "user:inherited", relation, modelV2Object(t, future), true)
	})

	t.Run("all direct and inherited deny combinations", func(t *testing.T) {
		relation := modelV2Relation(t, "resource_targets.read", "resource_target")
		organization := organizationResource(orgID)
		orgObject := modelV2Object(t, organization)
		for index, test := range []struct {
			name           string
			directAllow    bool
			inheritedAllow bool
			directDeny     bool
			inheritedDeny  bool
		}{
			{name: "direct allow direct deny", directAllow: true, directDeny: true},
			{name: "inherited allow direct deny", inheritedAllow: true, directDeny: true},
			{name: "direct allow inherited deny", directAllow: true, inheritedDeny: true},
			{name: "inherited allow inherited deny", inheritedAllow: true, inheritedDeny: true},
			{name: "multiple allows direct deny", directAllow: true, inheritedAllow: true, directDeny: true},
		} {
			t.Run(test.name, func(t *testing.T) {
				user := fmt.Sprintf("user:deny-%d", index)
				resource := ResourceRef{OrgID: orgID, Kind: "resource_target", ID: fmt.Sprintf("deny-target-%d", index)}
				object := modelV2Object(t, resource)
				tuples := []Tuple{structuralParentTuple(t, resource, organization)}
				var denies []Tuple
				if test.directAllow {
					tuples = append(tuples, Tuple{User: user, Relation: "allow_" + relation, Object: object})
				}
				if test.inheritedAllow {
					tuples = append(tuples, Tuple{User: user, Relation: "allow_" + relation, Object: orgObject})
				}
				if test.directDeny {
					denies = append(denies, Tuple{User: user, Relation: "deny_" + relation, Object: object})
				}
				if test.inheritedDeny {
					denies = append(denies, Tuple{User: user, Relation: "deny_" + relation, Object: orgObject})
				}
				tuples = append(tuples, denies...)
				writeModelV2Tuples(t, ctx, store, tuples)
				checkModelV2(t, ctx, store, user, relation, object, false)
				deleteModelV2Tuples(t, ctx, store, denies)
				checkModelV2(t, ctx, store, user, relation, object, true)
			})
		}
	})

	t.Run("cluster carrier and cross organization isolation", func(t *testing.T) {
		organization := organizationResource(orgID)
		cluster := ResourceRef{OrgID: orgID, Kind: "cluster", ID: "carrier-cluster"}
		instance := ResourceRef{OrgID: orgID, Kind: "resource_instance", ID: "carrier-instance"}
		relation := modelV2Relation(t, "resource_instances.read", "resource_instance")
		orgAllow := Tuple{User: "user:carrier", Relation: "allow_" + relation, Object: modelV2Object(t, organization)}
		orgDeny := Tuple{User: "user:carrier", Relation: "deny_" + relation, Object: modelV2Object(t, organization)}
		writeModelV2Tuples(t, ctx, store, []Tuple{
			orgAllow,
			structuralParentTuple(t, cluster, organization),
			structuralParentTuple(t, instance, cluster),
		})
		checkModelV2(t, ctx, store, "user:carrier", relation, modelV2Object(t, instance), true)
		writeModelV2Tuples(t, ctx, store, []Tuple{orgDeny})
		checkModelV2(t, ctx, store, "user:carrier", relation, modelV2Object(t, instance), false)
		deleteModelV2Tuples(t, ctx, store, []Tuple{orgDeny})
		checkModelV2(t, ctx, store, "user:carrier", relation, modelV2Object(t, instance), true)

		otherOrg := organizationResource("org:other")
		otherResource := ResourceRef{OrgID: "org:other", Kind: "resource_instance", ID: "other-instance"}
		otherCluster := ResourceRef{OrgID: "org:other", Kind: "cluster", ID: "other-cluster"}
		writeModelV2Tuples(t, ctx, store, []Tuple{
			structuralParentTuple(t, otherCluster, otherOrg),
			structuralParentTuple(t, otherResource, otherCluster),
		})
		checkModelV2(t, ctx, store, "user:carrier", relation, modelV2Object(t, otherResource), false)
	})
}

func TestModelV2PublicationAgainstOpenFGA(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	store := newModelV2IntegrationStore(t, ctx)
	orgID := "org:acme"
	organization := organizationResource(orgID)
	clusterA := ResourceRef{OrgID: orgID, Kind: "cluster", ID: "publication-a"}
	clusterB := ResourceRef{OrgID: orgID, Kind: "cluster", ID: "publication-b"}
	clusterOther := ResourceRef{OrgID: orgID, Kind: "cluster", ID: "publication-other"}
	writeModelV2Tuples(t, ctx, store, []Tuple{
		structuralParentTuple(t, clusterA, organization),
		structuralParentTuple(t, clusterB, organization),
		structuralParentTuple(t, clusterOther, organization),
	})
	orgObject := modelV2Object(t, organization)

	publicationTuple := func(resource, parent ResourceRef) Tuple {
		t.Helper()
		tuple, err := (PublicationEdge{Resource: resource, Parent: parent}).Tuple()
		if err != nil {
			t.Fatal(err)
		}
		return tuple
	}

	t.Run("organization publication and retraction", func(t *testing.T) {
		resource := ResourceRef{OrgID: orgID, Kind: "catalog_item", ID: "organization-publication"}
		object := modelV2Object(t, resource)
		edge := publicationTuple(resource, organization)
		checkModelV2(t, ctx, store, orgObject, RelationParent, object, false)
		writeModelV2Tuples(t, ctx, store, []Tuple{edge})
		checkModelV2(t, ctx, store, orgObject, RelationParent, object, true)
		deleteModelV2Tuples(t, ctx, store, []Tuple{edge})
		checkModelV2(t, ctx, store, orgObject, RelationParent, object, false)
	})

	t.Run("platform and organization decision inputs", func(t *testing.T) {
		for index, test := range []struct {
			name          string
			platformAllow bool
			orgAllow      bool
			platformDeny  bool
			orgDeny       bool
			want          bool
		}{
			{name: "missing organization allow", platformAllow: true, want: false},
			{name: "missing platform allow", orgAllow: true, want: false},
			{name: "both allow", platformAllow: true, orgAllow: true, want: true},
			{name: "platform deny wins", platformAllow: true, orgAllow: true, platformDeny: true, want: false},
			{name: "organization deny wins", platformAllow: true, orgAllow: true, orgDeny: true, want: false},
		} {
			t.Run(test.name, func(t *testing.T) {
				resource := ResourceRef{OrgID: orgID, Kind: "template", ID: fmt.Sprintf("platform-input-%d", index)}
				object := modelV2Object(t, resource)
				edge := publicationTuple(resource, organization)
				// This is a test-only oracle for the approved ResourcePolicy truth
				// table, not a document compiler. OpenFGA receives only final edges.
				published := test.platformAllow && test.orgAllow && !test.platformDeny && !test.orgDeny
				if published != test.want {
					t.Fatalf("invalid fixture: published=%t want=%t", published, test.want)
				}
				if published {
					writeModelV2Tuples(t, ctx, store, []Tuple{edge})
				}
				checkModelV2(t, ctx, store, orgObject, RelationParent, object, test.want)
				if published {
					deleteModelV2Tuples(t, ctx, store, []Tuple{edge})
					checkModelV2(t, ctx, store, orgObject, RelationParent, object, false)
				}
			})
		}
	})

	t.Run("exact cluster and multiple paths", func(t *testing.T) {
		exact := ResourceRef{OrgID: orgID, Kind: "template", ID: "exact-cluster"}
		exactObject := modelV2Object(t, exact)
		edgeA := publicationTuple(exact, clusterA)
		writeModelV2Tuples(t, ctx, store, []Tuple{edgeA})
		checkModelV2(t, ctx, store, modelV2Object(t, clusterA), RelationParent, exactObject, true)
		checkModelV2(t, ctx, store, modelV2Object(t, clusterB), RelationParent, exactObject, false)
		checkModelV2(t, ctx, store, orgObject, RelationParent, exactObject, false)
		deleteModelV2Tuples(t, ctx, store, []Tuple{edgeA})
		checkModelV2(t, ctx, store, modelV2Object(t, clusterA), RelationParent, exactObject, false)

		multiple := ResourceRef{OrgID: orgID, Kind: "catalog_item", ID: "multiple-publication"}
		multipleObject := modelV2Object(t, multiple)
		orgEdge := publicationTuple(multiple, organization)
		multiA := publicationTuple(multiple, clusterA)
		multiB := publicationTuple(multiple, clusterB)
		writeModelV2Tuples(t, ctx, store, []Tuple{orgEdge, multiA, multiB})
		for _, parent := range []ResourceRef{organization, clusterA, clusterB} {
			checkModelV2(t, ctx, store, modelV2Object(t, parent), RelationParent, multipleObject, true)
		}
		checkModelV2(t, ctx, store, modelV2Object(t, clusterOther), RelationParent, multipleObject, false)
		deleteModelV2Tuples(t, ctx, store, []Tuple{multiA})
		checkModelV2(t, ctx, store, modelV2Object(t, clusterA), RelationParent, multipleObject, false)
		checkModelV2(t, ctx, store, orgObject, RelationParent, multipleObject, true)
		checkModelV2(t, ctx, store, modelV2Object(t, clusterB), RelationParent, multipleObject, true)
		deleteModelV2Tuples(t, ctx, store, []Tuple{orgEdge})
		checkModelV2(t, ctx, store, orgObject, RelationParent, multipleObject, false)
		checkModelV2(t, ctx, store, modelV2Object(t, clusterB), RelationParent, multipleObject, true)
		deleteModelV2Tuples(t, ctx, store, []Tuple{multiB})
		checkModelV2(t, ctx, store, modelV2Object(t, clusterB), RelationParent, multipleObject, false)
	})

	t.Run("unpublished identity allow is not a candidate", func(t *testing.T) {
		unpublished := ResourceRef{OrgID: orgID, Kind: "catalog_item", ID: "unpublished-allow"}
		published := ResourceRef{OrgID: orgID, Kind: "catalog_item", ID: "published-allow"}
		relation := modelV2Relation(t, "catalog.items.read", "catalog_item")
		writeModelV2Tuples(t, ctx, store, []Tuple{
			{User: "user:candidate", Relation: "allow_" + relation, Object: modelV2Object(t, unpublished)},
			{User: "user:candidate", Relation: "allow_" + relation, Object: modelV2Object(t, published)},
			publicationTuple(published, organization),
		})
		var candidates []ResourceRef
		for _, resource := range []ResourceRef{unpublished, published} {
			allowed, err := store.Check(ctx, orgObject, RelationParent, modelV2Object(t, resource))
			if err != nil {
				t.Fatal(err)
			}
			if allowed {
				candidates = append(candidates, resource)
			}
		}
		if len(candidates) != 1 || candidates[0].ID != published.ID {
			t.Fatalf("publication-filtered candidates = %+v", candidates)
		}
	})
}
