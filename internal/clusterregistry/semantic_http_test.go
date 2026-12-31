package clusterregistry

import (
	"reflect"
	"testing"
	"time"
)

func TestSemanticClusterCursorRoundTrip(t *testing.T) {
	cursor := &ClusterCursor{CreatedAt: time.Date(2026, 12, 30, 1, 2, 3, 456789000, time.UTC), ID: "cluster-1"}
	encoded, err := encodeClusterCursor(cursor)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeClusterCursor(encoded)
	if err != nil || !reflect.DeepEqual(decoded, cursor) {
		t.Fatalf("decoded cursor = %#v, %v; want %#v", decoded, err, cursor)
	}
	for _, value := range []string{"not-base64!", "YWJj"} {
		if _, err := decodeClusterCursor(value); err == nil {
			t.Errorf("invalid cursor %q accepted", value)
		}
	}
}

func TestNewSemanticHandlerRequiresDependencies(t *testing.T) {
	if _, err := NewSemanticHandler(nil, nil, nil, nil); err == nil {
		t.Fatal("nil semantic cluster dependencies accepted")
	}
}
