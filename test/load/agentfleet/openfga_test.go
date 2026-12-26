package agentfleet

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTupleWriterUsesTupleKeysEnvelope(t *testing.T) {
	var operations []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/stores/store/write" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		var body map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		var model string
		if err := json.Unmarshal(body["authorization_model_id"], &model); err != nil || model != "model" {
			t.Fatalf("authorization model = %q, err=%v", model, err)
		}
		operation := "writes"
		if len(operations) == 1 {
			operation = "deletes"
		}
		var envelope struct {
			TupleKeys []map[string]string `json:"tuple_keys"`
		}
		if err := json.Unmarshal(body[operation], &envelope); err != nil {
			t.Fatalf("%s is not a tuple_keys envelope: %v", operation, err)
		}
		if len(envelope.TupleKeys) != 1 || envelope.TupleKeys[0]["relation"] != "parent" {
			t.Fatalf("unexpected %s envelope: %+v", operation, envelope)
		}
		operations = append(operations, operation)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	fixture, err := GenerateFleet(validCapturedShape(), "e2e-run-load", "org:e2e")
	if err != nil {
		t.Fatal(err)
	}
	writer := TupleWriter{Endpoint: server.URL, StoreID: "store", ModelID: "model", HTTPClient: server.Client()}
	for _, delete := range []bool{false, true} {
		if err := writer.Write(context.Background(), ParentAssignments(fixture)[:1], delete); err != nil {
			t.Fatal(err)
		}
	}
	if len(operations) != 2 || operations[0] != "writes" || operations[1] != "deletes" {
		t.Fatalf("operations = %v", operations)
	}
}

func TestParentAssignmentsCoverEveryFixtureObject(t *testing.T) {
	fixture, err := GenerateFleet(validCapturedShape(), "e2e-run-load", "org:e2e")
	if err != nil {
		t.Fatal(err)
	}
	tuples := ParentAssignments(fixture)
	if len(tuples) != 5101 {
		t.Fatalf("tuple count = %d, want 100 clusters + 5000 instances + 1 extension", len(tuples))
	}
	seenCluster, seenInstance, seenExtension := false, false, false
	for _, tuple := range tuples {
		switch tuple.Object {
		case "cluster:e2e-run-load-c000":
			seenCluster = tuple.User == "organization:e2e"
		case "resource_instance:" + fixture.Instances[0].ID:
			seenInstance = tuple.User == "cluster:e2e-run-load-c000"
		case "extension:e2e-run-load-command":
			seenExtension = true
		}
	}
	if !seenCluster || !seenInstance || !seenExtension {
		t.Fatalf("missing parent assignments: cluster=%v instance=%v extension=%v", seenCluster, seenInstance, seenExtension)
	}
}
