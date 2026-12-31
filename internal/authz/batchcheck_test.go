package authz

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	openfga "github.com/openfga/go-sdk"
	"github.com/openfga/go-sdk/client"
)

const (
	testBatchStoreID = "01ARZ3NDEKTSV4RRFFQ69G5FAX"
	testBatchModelID = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
)

type batchCheckHTTPFake struct {
	requests        []openfga.BatchCheckRequest
	statusByRequest map[int]int
	mu              sync.Mutex
}

func (f *batchCheckHTTPFake) snapshot() []openfga.BatchCheckRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]openfga.BatchCheckRequest(nil), f.requests...)
}

func newBatchCheckTestChecker(t *testing.T, respond func(int, openfga.BatchCheckRequest) openfga.BatchCheckResponse, releases ...string) (*BoundedBatchChecker, *batchCheckHTTPFake) {
	t.Helper()
	fake := &batchCheckHTTPFake{}
	if respond == nil {
		respond = defaultBatchCheckResponse
	}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.URL.Path != "/stores/"+testBatchStoreID+"/batch-check" {
			t.Errorf("unexpected request %s %s", request.Method, request.URL.Path)
			http.Error(writer, "not found", http.StatusNotFound)
			return
		}
		var body openfga.BatchCheckRequest
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Errorf("decode BatchCheck request: %v", err)
			http.Error(writer, "bad request", http.StatusBadRequest)
			return
		}
		fake.mu.Lock()
		requestIndex := len(fake.requests)
		fake.requests = append(fake.requests, body)
		status := fake.statusByRequest[requestIndex]
		fake.mu.Unlock()
		if status != 0 {
			http.Error(writer, "synthetic BatchCheck HTTP failure", status)
			return
		}
		response := respond(requestIndex, body)
		writer.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(writer).Encode(response); err != nil {
			t.Errorf("encode BatchCheck response: %v", err)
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
	release := ModelV2Version
	if len(releases) > 0 {
		release = releases[0]
	}
	store := &OpenFGAStore{client: sdk, modelID: testBatchModelID, modelVersion: release}
	resolver, err := NewOrganizationStoreResolver(store)
	if err != nil {
		t.Fatal(err)
	}
	checker, err := NewBoundedBatchChecker(resolver)
	if err != nil {
		t.Fatal(err)
	}
	return checker, fake
}

func defaultBatchCheckResponse(_ int, request openfga.BatchCheckRequest) openfga.BatchCheckResponse {
	results := map[string]openfga.BatchCheckSingleResult{}
	for _, item := range request.Checks {
		var index int
		_, _ = fmt.Sscanf(item.CorrelationId, "c-%06d", &index)
		allowed := index%2 == 0
		results[item.CorrelationId] = openfga.BatchCheckSingleResult{Allowed: &allowed}
	}
	return openfga.BatchCheckResponse{Result: &results}
}

func canonicalBatchCheckRequest(count int) BatchCheckRequest {
	request := BatchCheckRequest{
		OrgID:        "org:acme",
		Subject:      Subject{OrgID: "org:acme", UserID: "user-1"},
		Action:       "catalog.items.read",
		ResourceKind: "catalog_item",
	}
	for index := 0; index < count; index++ {
		request.Candidates = append(request.Candidates, ResourceRef{
			OrgID: "org:acme", Kind: "catalog_item", ID: fmt.Sprintf("candidate-%03d", index),
		})
	}
	return request
}

func TestBoundedBatchCheckChunksAndRestoresOrder(t *testing.T) {
	checker, fake := newBatchCheckTestChecker(t, nil)
	request := canonicalBatchCheckRequest(100)
	decisions, err := checker.BatchCheck(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if len(decisions) != 100 {
		t.Fatalf("decision count = %d", len(decisions))
	}
	for index, decision := range decisions {
		if decision.Resource.ID != fmt.Sprintf("candidate-%03d", index) || decision.Allowed != (index%2 == 0) {
			t.Fatalf("decision %d = %+v", index, decision)
		}
	}
	requests := fake.snapshot()
	if len(requests) != 2 || len(requests[0].Checks) != 50 || len(requests[1].Checks) != 50 {
		t.Fatalf("request chunks = %+v", requests)
	}
	seen := map[string]bool{}
	for _, request := range requests {
		if request.AuthorizationModelId == nil || *request.AuthorizationModelId != testBatchModelID {
			t.Fatalf("authorization model ID = %+v", request.AuthorizationModelId)
		}
		for _, item := range request.Checks {
			if seen[item.CorrelationId] {
				t.Fatalf("correlation %s reused across chunks", item.CorrelationId)
			}
			seen[item.CorrelationId] = true
			if item.TupleKey.Relation != "catalog_items_read" || item.TupleKey.User != "user:user-1" {
				t.Fatalf("batch item = %+v", item)
			}
		}
	}
	if len(seen) != 100 || seen["c-000000"] == false || seen["c-000099"] == false {
		t.Fatalf("correlation coverage = %d", len(seen))
	}
}

func TestBoundedBatchCheckCandidateBounds(t *testing.T) {
	for _, size := range []int{0, 1, 50, 100, 101} {
		t.Run(fmt.Sprintf("size-%d", size), func(t *testing.T) {
			checker, fake := newBatchCheckTestChecker(t, nil)
			decisions, err := checker.BatchCheck(context.Background(), canonicalBatchCheckRequest(size))
			if size == 101 {
				if err == nil || decisions != nil {
					t.Fatalf("over-limit result = %+v, %v", decisions, err)
				}
				if len(fake.snapshot()) != 0 {
					t.Fatal("over-limit page reached OpenFGA")
				}
				return
			}
			if err != nil || len(decisions) != size {
				t.Fatalf("decisions = %d, %v; want %d", len(decisions), err, size)
			}
			wantRequests := (size + BatchCheckChunkSize - 1) / BatchCheckChunkSize
			if len(fake.snapshot()) != wantRequests {
				t.Fatalf("request count = %d, want %d", len(fake.snapshot()), wantRequests)
			}
		})
	}
}

func TestBoundedBatchCheckRejectsBeforeNetwork(t *testing.T) {
	valid := canonicalBatchCheckRequest(2)
	tests := []struct {
		name   string
		mutate func(*BatchCheckRequest)
	}{
		{name: "empty org", mutate: func(request *BatchCheckRequest) { request.OrgID = "" }},
		{name: "subject org mismatch", mutate: func(request *BatchCheckRequest) { request.Subject.OrgID = "org:other" }},
		{name: "raw subject", mutate: func(request *BatchCheckRequest) { request.Subject.UserID = "user:user-1" }},
		{name: "unknown action", mutate: func(request *BatchCheckRequest) { request.Action = "crd.acme.widgets.read" }},
		{name: "publication action", mutate: func(request *BatchCheckRequest) { request.Action = "catalog.items.publish" }},
		{name: "wildcard action", mutate: func(request *BatchCheckRequest) { request.Action = "catalog.items.*" }},
		{name: "inapplicable action", mutate: func(request *BatchCheckRequest) { request.Action = "templates.templates.read" }},
		{name: "unknown resource kind", mutate: func(request *BatchCheckRequest) { request.ResourceKind = "crd" }},
		{name: "candidate kind mismatch", mutate: func(request *BatchCheckRequest) { request.Candidates[0].Kind = "template" }},
		{name: "candidate org mismatch", mutate: func(request *BatchCheckRequest) { request.Candidates[0].OrgID = "org:other" }},
		{name: "raw object", mutate: func(request *BatchCheckRequest) { request.Candidates[0].ID = "catalog_item:candidate-000" }},
		{name: "wildcard object", mutate: func(request *BatchCheckRequest) { request.Candidates[0].ID = "*" }},
		{name: "duplicate object", mutate: func(request *BatchCheckRequest) { request.Candidates[1] = request.Candidates[0] }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			checker, fake := newBatchCheckTestChecker(t, nil)
			request := valid
			request.Candidates = append([]ResourceRef(nil), valid.Candidates...)
			test.mutate(&request)
			decisions, err := checker.BatchCheck(context.Background(), request)
			if err == nil || decisions != nil {
				t.Fatalf("invalid request result = %+v, %v", decisions, err)
			}
			if len(fake.snapshot()) != 0 {
				t.Fatal("invalid request reached OpenFGA")
			}
		})
	}
}

func TestBoundedBatchCheckRejectsInvalidResponses(t *testing.T) {
	tests := []struct {
		name    string
		respond func(int, openfga.BatchCheckRequest) openfga.BatchCheckResponse
	}{
		{
			name: "per-item error",
			respond: func(index int, request openfga.BatchCheckRequest) openfga.BatchCheckResponse {
				response := defaultBatchCheckResponse(index, request)
				(*response.Result)["c-000000"] = openfga.BatchCheckSingleResult{Error: &openfga.CheckError{Message: openfga.PtrString("synthetic item failure")}}
				return response
			},
		},
		{
			name: "missing correlation",
			respond: func(index int, request openfga.BatchCheckRequest) openfga.BatchCheckResponse {
				response := defaultBatchCheckResponse(index, request)
				delete(*response.Result, "c-000001")
				return response
			},
		},
		{
			name: "unexpected correlation",
			respond: func(index int, request openfga.BatchCheckRequest) openfga.BatchCheckResponse {
				response := defaultBatchCheckResponse(index, request)
				allowed := true
				delete(*response.Result, "c-000001")
				(*response.Result)["c-999999"] = openfga.BatchCheckSingleResult{Allowed: &allowed}
				return response
			},
		},
		{
			name: "missing allowed",
			respond: func(index int, request openfga.BatchCheckRequest) openfga.BatchCheckResponse {
				response := defaultBatchCheckResponse(index, request)
				(*response.Result)["c-000000"] = openfga.BatchCheckSingleResult{}
				return response
			},
		},
		{
			name: "duplicate across chunks",
			respond: func(index int, request openfga.BatchCheckRequest) openfga.BatchCheckResponse {
				if index == 0 {
					return defaultBatchCheckResponse(index, request)
				}
				allowed := true
				results := map[string]openfga.BatchCheckSingleResult{"c-000000": {Allowed: &allowed}}
				return openfga.BatchCheckResponse{Result: &results}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			checker, _ := newBatchCheckTestChecker(t, test.respond)
			size := 2
			if test.name == "duplicate across chunks" {
				size = 100
			}
			decisions, err := checker.BatchCheck(context.Background(), canonicalBatchCheckRequest(size))
			if err == nil || decisions != nil {
				t.Fatalf("invalid response result = %+v, %v", decisions, err)
			}
		})
	}
}

func TestBoundedBatchCheckHTTPErrorDiscardsPriorChunk(t *testing.T) {
	checker, fake := newBatchCheckTestChecker(t, nil)
	fake.statusByRequest = map[int]int{1: http.StatusBadRequest}

	decisions, err := checker.BatchCheck(context.Background(), canonicalBatchCheckRequest(100))
	if err == nil || decisions != nil {
		t.Fatalf("failed second chunk result = %+v, %v; want no partial decisions", decisions, err)
	}
	if !strings.Contains(err.Error(), "candidates 50-99") {
		t.Fatalf("second chunk error = %v, want failing candidate range", err)
	}
	requests := fake.snapshot()
	if len(requests) != 2 || len(requests[0].Checks) != 50 || len(requests[1].Checks) != 50 {
		t.Fatalf("requests = %+v, want one successful and one failed 50-check chunk", requests)
	}
}

func TestBoundedBatchCheckConcurrentRequests(t *testing.T) {
	checker, fake := newBatchCheckTestChecker(t, nil)
	const callers = 8
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			decisions, err := checker.BatchCheck(context.Background(), canonicalBatchCheckRequest(100))
			if err != nil {
				errs <- err
				return
			}
			if len(decisions) != 100 {
				errs <- fmt.Errorf("decision count = %d, want 100", len(decisions))
				return
			}
			for index, decision := range decisions {
				if decision.Resource.ID != fmt.Sprintf("candidate-%03d", index) || decision.Allowed != (index%2 == 0) {
					errs <- fmt.Errorf("decision %d = %+v", index, decision)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	requests := fake.snapshot()
	if len(requests) != callers*2 {
		t.Fatalf("request count = %d, want %d", len(requests), callers*2)
	}
	for index, request := range requests {
		if len(request.Checks) != 50 {
			t.Errorf("request %d has %d checks, want 50", index, len(request.Checks))
		}
	}
}

func TestBoundedBatchCheckRequiresConfiguredClientAndModel(t *testing.T) {
	if _, err := NewBoundedBatchChecker(nil); err == nil {
		t.Fatal("nil resolver must be rejected")
	}
	resolver, err := NewOrganizationStoreResolver(&OpenFGAStore{modelVersion: ModelV2Version})
	if err != nil {
		t.Fatal(err)
	}
	checker, err := NewBoundedBatchChecker(resolver)
	if err != nil {
		t.Fatal(err)
	}
	decisions, err := checker.BatchCheck(context.Background(), canonicalBatchCheckRequest(1))
	if err == nil || decisions != nil || !strings.Contains(err.Error(), "client") {
		t.Fatalf("unconfigured client result = %+v, %v", decisions, err)
	}
}

func TestBoundedBatchCheckRequiresPositiveV2Release(t *testing.T) {
	for _, release := range []string{"", "v1-sha256-legacy", "v2-sha256-unknown", "unknown"} {
		t.Run(fmt.Sprintf("release-%q", release), func(t *testing.T) {
			checker, fake := newBatchCheckTestChecker(t, nil, release)
			decisions, err := checker.BatchCheck(context.Background(), canonicalBatchCheckRequest(1))
			if err == nil || decisions != nil || !strings.Contains(err.Error(), "pinned ModelV2") {
				t.Fatalf("BatchCheck = %+v, %v; want pinned ModelV2 error", decisions, err)
			}
			if requests := fake.snapshot(); len(requests) != 0 {
				t.Fatalf("invalid release made %d BatchCheck calls", len(requests))
			}
		})
	}
}
