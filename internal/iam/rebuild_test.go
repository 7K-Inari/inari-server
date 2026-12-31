package iam

import (
	"context"
	"errors"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func TestRebuildAllRequiresGlobalMaintenanceFence(t *testing.T) {
	rebuilder := &Rebuilder{}
	if _, err := rebuilder.RebuildAll(context.Background(), nil); !errors.Is(err, ErrGlobalMaintenanceRequired) {
		t.Fatalf("unfenced rebuild error = %v", err)
	}
}

func TestUnionRebuildSnapshotsAndBatchesAreCanonical(t *testing.T) {
	tupleA := authz.Tuple{User: "user:a", Relation: "allow_catalog_items_read", Object: "catalog_item:a"}
	tupleB := authz.Tuple{User: "user:b", Relation: "allow_catalog_items_read", Object: "catalog_item:b"}
	snapshots := map[string]ProjectionCompilation{
		"org:a": {Compilation: Compilation{OrgID: "org:a"}, Relationships: []authz.Tuple{tupleB, tupleA}},
		"org:b": {Compilation: Compilation{OrgID: "org:b"}, Relationships: []authz.Tuple{tupleA}},
	}
	union, owners := unionRebuildSnapshots([]string{"org:a", "org:b"}, snapshots)
	if len(union) != 2 || owners[tupleA] != "org:a" || owners[tupleB] != "org:a" {
		t.Fatalf("union/owners = %+v / %+v", union, owners)
	}
	batches := projectionTupleBatches([]authz.Tuple{tupleB, tupleA, tupleB}, 1)
	if len(batches) != 2 || len(batches[0]) != 1 || len(batches[1]) != 1 {
		t.Fatalf("batches = %+v", batches)
	}
}
