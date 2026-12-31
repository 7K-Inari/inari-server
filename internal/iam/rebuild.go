package iam

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/7K-Inari/inari-server/internal/authz"
)

// GlobalMaintenanceFence quiesces apply and incremental projection writers for
// the complete full-store recovery operation. Production composition must supply
// this fence; per-organization rebuild never requires it.
type GlobalMaintenanceFence interface {
	AcquireGlobalMaintenance(ctx context.Context) (GlobalMaintenanceLease, error)
}

type GlobalMaintenanceLease interface {
	RenewGlobalMaintenance(ctx context.Context) error
	ValidateGlobalMaintenance(ctx context.Context) error
	ReleaseGlobalMaintenance(ctx context.Context) error
}

var ErrGlobalMaintenanceRequired = errors.New("iam full rebuild requires a quiesced global maintenance fence")

type RebuildOptions struct {
	OrganizationPageSize int
	MaxOrganizations     int
}

// RebuildReport summarizes exact full-store convergence.
type RebuildReport struct {
	Organizations int
	Desired       int
	Added         int
	Deleted       int
	Orphans       int
	ReadPages     int
	Verified      bool
}

// Rebuilder reuses the same compiler, resolver, leases, and scoped writer.
type Rebuilder struct {
	projector *Projector
	pageSize  int
	maxOrgs   int
}

func NewRebuilder(projector *Projector, options RebuildOptions) (*Rebuilder, error) {
	if projector == nil {
		return nil, fmt.Errorf("iam rebuild projector is required")
	}
	if options.OrganizationPageSize == 0 {
		options.OrganizationPageSize = 100
	}
	if options.MaxOrganizations == 0 {
		options.MaxOrganizations = 10000
	}
	if options.OrganizationPageSize <= 0 || options.OrganizationPageSize > 1000 || options.MaxOrganizations <= 0 || options.MaxOrganizations > 100000 {
		return nil, fmt.Errorf("iam rebuild options are invalid: %+v", options)
	}
	return &Rebuilder{projector: projector, pageSize: options.OrganizationPageSize, maxOrgs: options.MaxOrganizations}, nil
}

func (r *Rebuilder) RebuildOrganization(ctx context.Context, orgID string) (ProjectionReport, error) {
	return r.projector.ReconcileOrganization(ctx, orgID)
}

func (r *Rebuilder) VerifyOrganization(ctx context.Context, orgID string) (ProjectionReport, error) {
	return r.projector.VerifyOrganization(ctx, orgID)
}

// RebuildAll performs global recovery only while an explicit quiesced fence and
// every relevant organization lease remain valid. It recompiles the complete
// union before every stale-deletion batch, so an invalid fence/concurrent apply
// aborts before deleting newly desired state.
func (r *Rebuilder) RebuildAll(ctx context.Context, fence GlobalMaintenanceFence) (report RebuildReport, err error) {
	if fence == nil {
		return RebuildReport{}, ErrGlobalMaintenanceRequired
	}
	maintenance, err := fence.AcquireGlobalMaintenance(ctx)
	if err != nil {
		return RebuildReport{}, err
	}
	defer func() {
		releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = maintenance.ReleaseGlobalMaintenance(releaseCtx)
	}()
	if err := validateGlobalMaintenance(ctx, maintenance); err != nil {
		return RebuildReport{}, err
	}
	// Only the fenced rebuilder may bypass the shared projection-writer lock;
	// ordinary callers cannot manufacture this package-private context marker.
	ctx = withGlobalMaintenanceWriter(ctx)
	organizations, err := r.listOrganizations(ctx)
	if err != nil {
		return RebuildReport{}, err
	}
	guards := map[string]*projectionLeaseGuard{}
	for _, orgID := range organizations {
		lease, err := r.projector.store.AcquireProjectionLock(ctx, orgID, r.projector.options.Owner+"-rebuild", r.projector.options.LeaseTTL)
		if err != nil {
			releaseRebuildGuards(guards)
			return RebuildReport{}, err
		}
		guards[orgID] = &projectionLeaseGuard{store: r.projector.store, lease: lease, ttl: r.projector.options.LeaseTTL}
	}
	defer releaseRebuildGuards(guards)
	snapshots := map[string]ProjectionCompilation{}
	defer func() {
		if err == nil {
			return
		}
		for orgID, projected := range snapshots {
			failureCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			_ = r.projector.store.RecordProjectionFailure(failureCtx, guards[orgID].current(), projected.Revision, err.Error())
			cancel()
		}
	}()
	for _, orgID := range organizations {
		if err := validateGlobalMaintenance(ctx, maintenance); err != nil {
			return RebuildReport{}, err
		}
		projected, err := r.projector.load(ctx, orgID)
		if err != nil {
			if status, statusErr := r.projector.store.GetProjectionStatus(ctx, orgID); statusErr == nil {
				_ = r.projector.store.RecordProjectionFailure(ctx, guards[orgID].current(), status.DesiredPolicyRevision, err.Error())
			}
			return RebuildReport{}, err
		}
		guard := guards[orgID]
		if err := guard.renew(ctx); err != nil {
			return RebuildReport{}, err
		}
		if err := refreshProjectionDesired(ctx, r.projector.store, guard.current(), projected.Revision, projectionHashes(projected.Compilation)); err != nil {
			return RebuildReport{}, err
		}
		snapshots[orgID] = projected
	}
	report = RebuildReport{Organizations: len(organizations)}
	desired, owners := unionRebuildSnapshots(organizations, snapshots)
	if len(desired) > r.projector.options.MaxReadTuples {
		return report, fmt.Errorf("%w: desired union exceeds %d", ErrProjectionReadLimit, r.projector.options.MaxReadTuples)
	}
	report.Desired = len(desired)
	actual, pages, err := r.projector.readGlobalActual(ctx)
	report.ReadPages += pages
	if err != nil {
		return report, err
	}
	changes, err := diffProjectionRelationships(desired, actual)
	if err != nil {
		return report, err
	}
	scopedRetract := map[string][]authz.Tuple{}
	var orphans []authz.Tuple
	managed := projectionManagedRelations()
	for _, tuple := range changes.Retract {
		owner := ""
		for _, orgID := range organizations {
			scoped, err := tupleScopedToOrganizationManaged(snapshots[orgID].scope, tuple, orgID, managed)
			if err != nil {
				return report, err
			}
			if scoped {
				owner = orgID
				break
			}
		}
		if owner == "" {
			orphans = append(orphans, tuple)
		} else {
			scopedRetract[owner] = append(scopedRetract[owner], tuple)
		}
	}
	report.Orphans = len(orphans)
	// All retractions, including explicit raw/orphan recovery, precede grants.
	for _, orgID := range organizations {
		batches := projectionTupleBatches(scopedRetract[orgID], r.projector.options.BatchSize)
		for _, batch := range batches {
			if err := r.revalidateRebuildUnion(ctx, maintenance, organizations, guards, snapshots); err != nil {
				return report, err
			}
			if err := r.writeRebuildBatch(ctx, maintenance, orgID, guards, snapshots, batch, true); err != nil {
				return report, err
			}
			if err := r.revalidateRebuildUnion(ctx, maintenance, organizations, guards, snapshots); err != nil {
				return report, err
			}
			report.Deleted += len(batch)
		}
	}
	if len(orphans) != 0 && len(organizations) == 0 {
		return report, fmt.Errorf("%w: orphan cleanup has no organization writer scope", ErrGlobalMaintenanceRequired)
	}
	for _, batch := range projectionTupleBatches(orphans, r.projector.options.BatchSize) {
		deleted := false
		for _, orgID := range organizations {
			if err := r.revalidateRebuildUnion(ctx, maintenance, organizations, guards, snapshots); err != nil {
				return report, err
			}
			// Full recovery deliberately invalidates every active scope for a raw
			// orphan. Subsequent idempotent deletes do not change tuple state.
			if err := r.writeRebuildBatch(ctx, maintenance, orgID, guards, snapshots, batch, true); err != nil {
				return report, err
			}
			if err := r.revalidateRebuildUnion(ctx, maintenance, organizations, guards, snapshots); err != nil {
				return report, err
			}
			deleted = true
		}
		if deleted {
			report.Deleted += len(batch)
		}
	}
	grants := map[string][]authz.Tuple{}
	for _, tuple := range changes.Grant {
		orgID := owners[tuple]
		if orgID == "" {
			return report, fmt.Errorf("%w: missing grant owner for %+v", ErrInvalidCompilation, tuple)
		}
		grants[orgID] = append(grants[orgID], tuple)
	}
	for _, orgID := range organizations {
		for _, batch := range projectionTupleBatches(grants[orgID], r.projector.options.BatchSize) {
			if err := r.revalidateRebuildUnion(ctx, maintenance, organizations, guards, snapshots); err != nil {
				return report, err
			}
			if err := r.writeRebuildBatch(ctx, maintenance, orgID, guards, snapshots, batch, false); err != nil {
				return report, err
			}
			if err := r.revalidateRebuildUnion(ctx, maintenance, organizations, guards, snapshots); err != nil {
				return report, err
			}
			report.Added += len(batch)
		}
	}
	if err := r.revalidateRebuildUnion(ctx, maintenance, organizations, guards, snapshots); err != nil {
		return report, err
	}
	actualAfter, pages, err := r.projector.readGlobalActual(ctx)
	report.ReadPages += pages
	if err != nil {
		return report, err
	}
	remaining, err := diffProjectionRelationships(desired, actualAfter)
	if err != nil {
		return report, err
	}
	if len(remaining.Retract) != 0 || len(remaining.Grant) != 0 {
		return report, fmt.Errorf("%w: full rebuild has %d missing and %d stale", ErrProjectionVerification, len(remaining.Grant), len(remaining.Retract))
	}
	// The final actual read is itself an observation window. Prove that the
	// source union did not change during that read before recording convergence.
	if err := r.revalidateRebuildUnion(ctx, maintenance, organizations, guards, snapshots); err != nil {
		return report, err
	}
	for _, orgID := range organizations {
		if err := validateGlobalMaintenance(ctx, maintenance); err != nil {
			return report, err
		}
		projected := snapshots[orgID]
		hashes := projectionHashes(projected.Compilation)
		if err := r.projector.store.RecordProjectionConverged(ctx, guards[orgID].current(), projected.Revision, hashes.Document, hashes.Selector, hashes.Publication); err != nil {
			return report, err
		}
	}
	report.Verified = true
	return report, nil
}

func (r *Rebuilder) writeRebuildBatch(ctx context.Context, maintenance GlobalMaintenanceLease, orgID string, guards map[string]*projectionLeaseGuard, snapshots map[string]ProjectionCompilation, batch []authz.Tuple, remove bool) error {
	if err := validateGlobalMaintenance(ctx, maintenance); err != nil {
		return err
	}
	guard := guards[orgID]
	projected, ok := snapshots[orgID]
	if guard == nil || !ok {
		return fmt.Errorf("%w: missing target fence for %s", ErrInvalidCompilation, orgID)
	}
	// Union revalidation covers every org sequentially. Renew and validate the
	// target again as the final operation before its writer so later-org work or
	// an expired/replacement token can never authorize a stale batch.
	if err := guard.renew(ctx); err != nil {
		return err
	}
	if err := validateProjectionDesired(ctx, r.projector.store, guard.current(), projected.Revision, projectionHashes(projected.Compilation)); err != nil {
		return err
	}
	batchCtx, cancel := context.WithTimeout(ctx, r.projector.options.BatchTimeout)
	defer cancel()
	if remove {
		return r.projector.writer.DeleteTuplesForOrganization(batchCtx, authz.OrgID(orgID), batch)
	}
	return r.projector.writer.WriteTuplesForOrganization(batchCtx, authz.OrgID(orgID), batch)
}

func validateGlobalMaintenance(ctx context.Context, maintenance GlobalMaintenanceLease) error {
	if err := maintenance.RenewGlobalMaintenance(ctx); err != nil {
		return err
	}
	return maintenance.ValidateGlobalMaintenance(ctx)
}

func (r *Rebuilder) revalidateRebuildUnion(ctx context.Context, maintenance GlobalMaintenanceLease, organizations []string, guards map[string]*projectionLeaseGuard, snapshots map[string]ProjectionCompilation) error {
	if err := validateGlobalMaintenance(ctx, maintenance); err != nil {
		return err
	}
	for _, orgID := range organizations {
		guard := guards[orgID]
		if err := guard.renew(ctx); err != nil {
			return err
		}
		fresh, err := r.projector.load(ctx, orgID)
		if err != nil {
			return err
		}
		if fresh.fingerprint != snapshots[orgID].fingerprint {
			return fmt.Errorf("%w: organization %s changed during global rebuild", ErrStaleRevision, orgID)
		}
		projected := snapshots[orgID]
		if err := validateProjectionDesired(ctx, r.projector.store, guard.current(), projected.Revision, projectionHashes(projected.Compilation)); err != nil {
			return err
		}
	}
	return validateGlobalMaintenance(ctx, maintenance)
}

func unionRebuildSnapshots(organizations []string, snapshots map[string]ProjectionCompilation) ([]authz.Tuple, map[authz.Tuple]string) {
	owners := map[authz.Tuple]string{}
	for _, orgID := range organizations {
		for _, tuple := range snapshots[orgID].DesiredRelationships() {
			if _, exists := owners[tuple]; !exists {
				owners[tuple] = orgID
			}
		}
	}
	union := make([]authz.Tuple, 0, len(owners))
	for tuple := range owners {
		union = append(union, tuple)
	}
	return authz.CanonicalTuples(union), owners
}

func (r *Rebuilder) listOrganizations(ctx context.Context) ([]string, error) {
	var organizations []string
	after := ""
	for {
		rows, err := r.projector.store.database.Pool.Query(ctx, `SELECT id FROM organizations
			WHERE id>$1 AND status IN ('active','deleting') ORDER BY id LIMIT $2`, after, r.pageSize)
		if err != nil {
			return nil, err
		}
		count := 0
		for rows.Next() {
			var orgID string
			if err := rows.Scan(&orgID); err != nil {
				rows.Close()
				return nil, err
			}
			organizations = append(organizations, orgID)
			if len(organizations) > r.maxOrgs {
				rows.Close()
				return nil, fmt.Errorf("%w: rebuild exceeds %d organizations", ErrCompilerLimit, r.maxOrgs)
			}
			after = orgID
			count++
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		if count < r.pageSize {
			sort.Strings(organizations)
			return organizations, nil
		}
	}
}

func projectionTupleBatches(tuples []authz.Tuple, size int) [][]authz.Tuple {
	tuples = authz.CanonicalTuples(tuples)
	var batches [][]authz.Tuple
	for start := 0; start < len(tuples); start += size {
		batches = append(batches, tuples[start:min(start+size, len(tuples))])
	}
	return batches
}

func releaseRebuildGuards(guards map[string]*projectionLeaseGuard) {
	for _, guard := range guards {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = guard.store.ReleaseProjectionLock(ctx, guard.current())
		cancel()
	}
}

// VerifyAll is read-only and compares the complete managed union with actual state.
func (r *Rebuilder) VerifyAll(ctx context.Context) (RebuildReport, error) {
	organizations, err := r.listOrganizations(ctx)
	if err != nil {
		return RebuildReport{}, err
	}
	snapshots := map[string]ProjectionCompilation{}
	for _, orgID := range organizations {
		projected, err := r.projector.load(ctx, orgID)
		if err != nil {
			return RebuildReport{}, err
		}
		snapshots[orgID] = projected
	}
	desired, _ := unionRebuildSnapshots(organizations, snapshots)
	if len(desired) > r.projector.options.MaxReadTuples {
		return RebuildReport{}, fmt.Errorf("%w: desired union exceeds %d", ErrProjectionReadLimit, r.projector.options.MaxReadTuples)
	}
	actual, pages, err := r.projector.readGlobalActual(ctx)
	report := RebuildReport{Organizations: len(organizations), Desired: len(desired), ReadPages: pages}
	if err != nil {
		return report, err
	}
	changes, err := diffProjectionRelationships(desired, actual)
	if err != nil {
		return report, err
	}
	for _, orgID := range organizations {
		fresh, err := r.projector.load(ctx, orgID)
		if err != nil {
			return report, err
		}
		if fresh.fingerprint != snapshots[orgID].fingerprint {
			return report, fmt.Errorf("%w: organization %s changed during verification", ErrStaleRevision, orgID)
		}
	}
	report.Added = len(changes.Grant)
	report.Deleted = len(changes.Retract)
	report.Verified = report.Added == 0 && report.Deleted == 0
	if !report.Verified {
		return report, fmt.Errorf("%w: full verify has %d missing and %d stale", ErrProjectionVerification, report.Added, report.Deleted)
	}
	return report, nil
}
