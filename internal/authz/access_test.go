package authz

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/openfga/go-sdk/client"
)

func canonicalCheckRequest() CheckRequest {
	return CheckRequest{
		OrgID:    "org:acme",
		Subject:  Subject{OrgID: "org:acme", UserID: "user-1"},
		Action:   "catalog.items.read",
		Resource: ResourceRef{OrgID: "org:acme", Kind: "catalog_item", ID: "item-1"},
	}
}

type semanticCheckHTTPFake struct {
	calls    atomic.Int64
	tupleKey map[string]string
}

func newSemanticCheckTestStore(t *testing.T, release string, statuses ...int) (*OpenFGAStore, *semanticCheckHTTPFake) {
	t.Helper()
	fake := &semanticCheckHTTPFake{}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.URL.Path != "/stores/"+testBatchStoreID+"/check" {
			t.Errorf("unexpected request %s %s", request.Method, request.URL.Path)
			http.Error(writer, "not found", http.StatusNotFound)
			return
		}
		fake.calls.Add(1)
		if len(statuses) > 0 && statuses[0] != 0 {
			http.Error(writer, "synthetic OpenFGA failure", statuses[0])
			return
		}
		var body struct {
			TupleKey map[string]string `json:"tuple_key"`
		}
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Errorf("decode Check request: %v", err)
			http.Error(writer, "bad request", http.StatusBadRequest)
			return
		}
		fake.tupleKey = body.TupleKey
		writer.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(writer).Encode(map[string]bool{"allowed": true}); err != nil {
			t.Errorf("encode Check response: %v", err)
		}
	}))
	t.Cleanup(server.Close)
	sdk, err := client.NewSdkClient(&client.ClientConfiguration{
		ApiUrl:               server.URL,
		StoreId:              testBatchStoreID,
		AuthorizationModelId: testBatchModelID,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &OpenFGAStore{client: sdk, modelID: testBatchModelID, modelVersion: release}, fake
}

func newSemanticCheckTestAuthorizer(t *testing.T, store *OpenFGAStore) *DirectSemanticAuthorizer {
	t.Helper()
	resolver, err := NewOrganizationStoreResolver(store)
	if err != nil {
		t.Fatal(err)
	}
	authorizer, err := NewDirectSemanticAuthorizer(resolver)
	if err != nil {
		t.Fatal(err)
	}
	return authorizer
}

func TestDirectSemanticAuthorizerCanonicalCheck(t *testing.T) {
	store, fake := newSemanticCheckTestStore(t, ModelV2Version)
	authorizer := newSemanticCheckTestAuthorizer(t, store)
	allowed, err := authorizer.Check(context.Background(), canonicalCheckRequest())
	if err != nil || !allowed {
		t.Fatalf("Check = %t, %v; want true, nil", allowed, err)
	}
	want := map[string]string{
		"user": "user:user-1", "relation": "catalog_items_read", "object": "catalog_item:item-1",
	}
	for key, value := range want {
		if fake.tupleKey[key] != value {
			t.Errorf("Check tuple %s = %q, want %q (all tuple keys: %v)", key, fake.tupleKey[key], value, fake.tupleKey)
		}
	}
}

func TestDirectSemanticAuthorizerOrganizationResourceTargetManage(t *testing.T) {
	store, fake := newSemanticCheckTestStore(t, ModelV2Version)
	authorizer := newSemanticCheckTestAuthorizer(t, store)
	request := canonicalCheckRequest()
	request.Action = "resource_targets.manage"
	request.Resource = ResourceRef{OrgID: "org:acme", Kind: "organization", ID: "acme"}
	allowed, err := authorizer.Check(context.Background(), request)
	if err != nil || !allowed {
		t.Fatalf("organization resource target manage Check = %t, %v", allowed, err)
	}
	want := map[string]string{"user": "user:user-1", "relation": "resource_targets_manage", "object": "organization:acme"}
	for key, value := range want {
		if fake.tupleKey[key] != value {
			t.Errorf("Check tuple %s = %q, want %q", key, fake.tupleKey[key], value)
		}
	}
}

func TestDirectSemanticAuthorizerApprovedOrganizationChecks(t *testing.T) {
	for _, test := range []struct {
		action   Action
		relation string
	}{
		{action: "resource_instances.create", relation: "resource_instances_create"},
		{action: "policies.packs.read", relation: "policies_packs_read"},
		{action: "policies.packs.manage", relation: "policies_packs_manage"},
		{action: "fleet.cluster_sets.manage", relation: "fleet_cluster_sets_manage"},
		{action: "fleet.rollouts.manage", relation: "fleet_rollouts_manage"},
		{action: "zones.zones.manage", relation: "zones_zones_manage"},
		{action: "notifications.endpoints.manage", relation: "notifications_endpoints_manage"},
		{action: "secret_stores.read", relation: "secret_stores_read"},
		{action: "secret_stores.manage", relation: "secret_stores_manage"},
		{action: "audit.events.read", relation: "audit_events_read"},
		{action: "audit.events.export", relation: "audit_events_export"},
	} {
		t.Run(string(test.action), func(t *testing.T) {
			store, fake := newSemanticCheckTestStore(t, ModelV2Version)
			authorizer := newSemanticCheckTestAuthorizer(t, store)
			allowed, err := authorizer.Check(context.Background(), CheckRequest{
				OrgID: "org:acme", Subject: Subject{OrgID: "org:acme", UserID: "user-1"},
				Action: test.action, Resource: ResourceRef{OrgID: "org:acme", Kind: "organization", ID: "acme"},
			})
			if err != nil || !allowed {
				t.Fatalf("organization Check = %t, %v", allowed, err)
			}
			if fake.tupleKey["relation"] != test.relation || fake.tupleKey["object"] != "organization:acme" {
				t.Fatalf("Check tuple = %v, want relation %q on organization:acme", fake.tupleKey, test.relation)
			}
		})
	}
}

func TestDirectSemanticAuthorizerRejectsInvalidRequestBeforeNetwork(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*CheckRequest)
		want   string
	}{
		{name: "empty org", mutate: func(request *CheckRequest) { request.OrgID = "" }, want: "organization ID"},
		{name: "subject org mismatch", mutate: func(request *CheckRequest) { request.Subject.OrgID = "org:other" }, want: "subject organization"},
		{name: "resource org mismatch", mutate: func(request *CheckRequest) { request.Resource.OrgID = "org:other" }, want: "resource organization"},
		{name: "raw subject", mutate: func(request *CheckRequest) { request.Subject.UserID = "user:user-1" }, want: "invalid user subject"},
		{name: "unknown action", mutate: func(request *CheckRequest) { request.Action = "crd.acme.widgets.read" }, want: "unknown action"},
		{name: "publication action", mutate: func(request *CheckRequest) { request.Action = "catalog.items.publish" }, want: "not an identity action"},
		{name: "wildcard action", mutate: func(request *CheckRequest) { request.Action = "catalog.items.*" }, want: "unknown action"},
		{name: "inapplicable action", mutate: func(request *CheckRequest) { request.Action = "templates.templates.read" }, want: "does not apply"},
		{name: "unknown resource", mutate: func(request *CheckRequest) { request.Resource.Kind = "crd" }, want: "unknown resource kind"},
		{name: "raw object", mutate: func(request *CheckRequest) { request.Resource.ID = "catalog_item:item-1" }, want: "invalid catalog_item object ID"},
		{name: "wildcard object", mutate: func(request *CheckRequest) { request.Resource.ID = "*" }, want: "invalid catalog_item object ID"},
		{name: "organization mismatch", mutate: func(request *CheckRequest) {
			request.Action = "organization.read"
			request.Resource = ResourceRef{OrgID: "org:acme", Kind: "organization", ID: "other"}
		}, want: "does not match"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store, fake := newSemanticCheckTestStore(t, ModelV2Version)
			authorizer := newSemanticCheckTestAuthorizer(t, store)
			request := canonicalCheckRequest()
			test.mutate(&request)
			allowed, err := authorizer.Check(context.Background(), request)
			if err == nil || allowed || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Check = %t, %v; want false and error containing %q", allowed, err, test.want)
			}
			if calls := fake.calls.Load(); calls != 0 {
				t.Fatalf("invalid request made %d OpenFGA calls", calls)
			}
		})
	}
}

func TestDirectSemanticAuthorizerRequiresPositiveV2Release(t *testing.T) {
	for _, release := range []string{"", "v1-sha256-legacy", "v2-sha256-unknown", "unknown"} {
		t.Run(fmt.Sprintf("release-%q", release), func(t *testing.T) {
			store, fake := newSemanticCheckTestStore(t, release)
			authorizer := newSemanticCheckTestAuthorizer(t, store)
			allowed, err := authorizer.Check(context.Background(), canonicalCheckRequest())
			if err == nil || allowed || !strings.Contains(err.Error(), "pinned ModelV2") {
				t.Fatalf("Check = %t, %v; want pinned ModelV2 error", allowed, err)
			}
			if calls := fake.calls.Load(); calls != 0 {
				t.Fatalf("invalid release made %d OpenFGA calls", calls)
			}
		})
	}
}

func TestDirectSemanticAuthorizerPropagatesOpenFGAError(t *testing.T) {
	store, fake := newSemanticCheckTestStore(t, ModelV2Version, http.StatusInternalServerError)
	authorizer := newSemanticCheckTestAuthorizer(t, store)
	allowed, err := authorizer.Check(context.Background(), canonicalCheckRequest())
	if err == nil || allowed {
		t.Fatalf("Check = %t, %v; want false and OpenFGA error", allowed, err)
	}
	if calls := fake.calls.Load(); calls == 0 {
		t.Fatal("OpenFGA error path made no request")
	}
}

func TestRequireModelV2RejectsNilAndMissingMetadata(t *testing.T) {
	var nilStore *OpenFGAStore
	for _, store := range []any{nil, nilStore, newCountingStore()} {
		if err := requireModelV2(store); err == nil {
			t.Fatalf("store %T (%v) passed without positive V2 metadata", store, store)
		}
	}
}
