package authzrebuild

import (
	"context"
	"fmt"
	"strings"

	"github.com/7K-Inari/inari-server/internal/authz"
)

const (
	rebuildBatchSize     = 100
	maxSourceConsistency = 2
)

// Rebuilder converges and verifies one complete OpenFGA projection.
type Rebuilder struct {
	source Source
	store  authz.TupleSnapshotStore
}

func NewRebuilder(source Source, store authz.TupleSnapshotStore) *Rebuilder {
	return &Rebuilder{source: source, store: store}
}

// RebuildAndVerify converges the managed tuple set and verifies exact desired
// state before reporting success.
func (r *Rebuilder) RebuildAndVerify(ctx context.Context) (Report, error) {
	var report Report
	for attempt := 0; attempt < maxSourceConsistency; attempt++ {
		projectionA, err := r.loadProjection(ctx)
		if err != nil {
			return report, err
		}
		actual, err := r.store.ReadAllTuples(ctx)
		if err != nil {
			return report, err
		}
		add, remove, err := diffManaged(projectionA.Tuples, actual)
		if err != nil {
			return report, err
		}
		if err := applyTupleDiff(ctx, r.store, add, remove); err != nil {
			return report, err
		}
		report.Added += len(add)
		report.Deleted += len(remove)

		projectionB, err := r.loadProjection(ctx)
		if err != nil {
			return report, err
		}
		if projectionA.Fingerprint() != projectionB.Fingerprint() {
			report = rebuildReport(projectionB, report.Added, report.Deleted, countUnmanaged(actual), false)
			continue
		}
		actualAfter, err := r.store.ReadAllTuples(ctx)
		if err != nil {
			return report, err
		}
		missing, stale, err := diffManaged(projectionB.Tuples, actualAfter)
		if err != nil {
			return report, err
		}
		report = rebuildReport(projectionB, report.Added, report.Deleted, countUnmanaged(actualAfter), len(missing) == 0 && len(stale) == 0)
		if !report.Verified {
			return report, fmt.Errorf("authzrebuild: verification mismatch: %d missing, %d stale", len(missing), len(stale))
		}
		return report, nil
	}
	return report, fmt.Errorf("authzrebuild: source changed across %d rebuild attempts", maxSourceConsistency)
}

// Verify compares desired and actual state without mutating OpenFGA.
func (r *Rebuilder) Verify(ctx context.Context) (Report, error) {
	projection, err := r.loadProjection(ctx)
	if err != nil {
		return Report{}, err
	}
	actual, err := r.store.ReadAllTuples(ctx)
	if err != nil {
		return Report{}, err
	}
	missing, stale, err := diffManaged(projection.Tuples, actual)
	if err != nil {
		return Report{}, err
	}
	report := rebuildReport(projection, 0, 0, countUnmanaged(actual), len(missing) == 0 && len(stale) == 0)
	report.Added = len(missing)
	report.Deleted = len(stale)
	if !report.Verified {
		return report, fmt.Errorf("authzrebuild: verification mismatch: %d missing, %d stale", len(missing), len(stale))
	}
	return report, nil
}

func (r *Rebuilder) loadProjection(ctx context.Context) (Projection, error) {
	snapshot, err := r.source.LoadSnapshot(ctx)
	if err != nil {
		return Projection{}, fmt.Errorf("authzrebuild: load source: %w", err)
	}
	projection, err := BuildProjection(snapshot)
	if err != nil {
		return Projection{}, fmt.Errorf("authzrebuild: build projection: %w", err)
	}
	return projection, nil
}

func rebuildReport(projection Projection, added, deleted, preserved int, verified bool) Report {
	return Report{
		ActiveOrganizations: len(projection.ActiveOrganizations),
		Teams:               len(projection.Teams),
		Desired:             len(projection.Tuples),
		Added:               added,
		Deleted:             deleted,
		PreservedUnmanaged:  preserved,
		Verified:            verified,
	}
}

func diffManaged(desired, actual []authz.Tuple) (add, remove []authz.Tuple, err error) {
	desiredSet := make(map[authz.Tuple]bool, len(desired))
	for _, tuple := range desired {
		managed, err := isManagedTuple(tuple)
		if err != nil {
			return nil, nil, err
		}
		if !managed {
			return nil, nil, fmt.Errorf("authzrebuild: desired tuple outside managed relations: %+v", tuple)
		}
		desiredSet[tuple] = true
	}
	actualSet := make(map[authz.Tuple]bool, len(actual))
	for _, tuple := range actual {
		managed, err := isManagedTuple(tuple)
		if err != nil {
			return nil, nil, err
		}
		if managed {
			actualSet[tuple] = true
		}
	}
	for tuple := range desiredSet {
		if !actualSet[tuple] {
			add = append(add, tuple)
		}
	}
	for tuple := range actualSet {
		if !desiredSet[tuple] {
			remove = append(remove, tuple)
		}
	}
	return authz.CanonicalTuples(add), authz.CanonicalTuples(remove), nil
}

func isManagedTuple(tuple authz.Tuple) (bool, error) {
	objectType, _, found := strings.Cut(tuple.Object, ":")
	if !found {
		return false, fmt.Errorf("authzrebuild: malformed object %q", tuple.Object)
	}
	for _, relation := range authz.ManagedRelations() {
		if relation.Object == objectType && relation.Relation == tuple.Relation {
			return true, nil
		}
	}
	return false, nil
}

func countUnmanaged(actual []authz.Tuple) int {
	count := 0
	for _, tuple := range actual {
		managed, err := isManagedTuple(tuple)
		if err == nil && !managed {
			count++
		}
	}
	return count
}

func applyTupleDiff(ctx context.Context, store authz.TupleSnapshotStore, add, remove []authz.Tuple) error {
	// Retraction precedes grants so a moved permission fails closed during
	// convergence. Each call is bounded by OpenFGA's write batch limit.
	for _, batch := range tupleBatches(remove) {
		if err := store.DeleteTuples(ctx, batch); err != nil {
			return fmt.Errorf("authzrebuild: delete stale tuples: %w", err)
		}
	}
	for _, batch := range tupleBatches(add) {
		if err := store.WriteTuples(ctx, batch); err != nil {
			return fmt.Errorf("authzrebuild: write missing tuples: %w", err)
		}
	}
	return nil
}

func tupleBatches(tuples []authz.Tuple) [][]authz.Tuple {
	if len(tuples) == 0 {
		return nil
	}
	var batches [][]authz.Tuple
	for start := 0; start < len(tuples); start += rebuildBatchSize {
		end := start + rebuildBatchSize
		if end > len(tuples) {
			end = len(tuples)
		}
		batches = append(batches, tuples[start:end])
	}
	return batches
}
