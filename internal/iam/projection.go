package iam

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/google/uuid"
)

// ProjectionCompilation retains the compiler's logical explanations while
// replacing only publishable OpenFGA object addresses with org-fenced keys.
type ProjectionCompilation struct {
	Compilation
	Relationships []authz.Tuple
	Membership    []authz.Tuple
	scope         projectionScope
	fingerprint   string
}

// DesiredRelationships returns the complete canonical IAM/membership projection.
func (p ProjectionCompilation) DesiredRelationships() []authz.Tuple {
	tuples := make([]authz.Tuple, 0, len(p.Relationships)+len(p.Membership))
	tuples = append(tuples, p.Relationships...)
	tuples = append(tuples, p.Membership...)
	return authz.CanonicalTuples(tuples)
}

type projectionScope struct {
	Objects map[string]struct{}
	Teams   map[string]struct{}
}

func projectionManagedRelations() map[authz.ObjectRelation]struct{} {
	managed := map[authz.ObjectRelation]struct{}{{Object: authz.TypeTeam, Relation: authz.RelationMember}: {}}
	registry := authz.CanonicalActionRegistry()
	for _, action := range registry.Actions() {
		if action.Class != authz.ActionClassIdentity {
			continue
		}
		for _, kind := range action.Resources {
			resource, ok := registry.LookupResource(kind)
			if !ok {
				continue
			}
			relation, err := registry.IdentityRelation(action.ID, kind)
			if err != nil {
				continue
			}
			managed[authz.ObjectRelation{Object: resource.OpenFGAType, Relation: "allow_" + relation}] = struct{}{}
			managed[authz.ObjectRelation{Object: resource.OpenFGAType, Relation: "deny_" + relation}] = struct{}{}
			managed[authz.ObjectRelation{Object: authz.TypeOrganization, Relation: "allow_" + relation}] = struct{}{}
			managed[authz.ObjectRelation{Object: authz.TypeOrganization, Relation: "deny_" + relation}] = struct{}{}
		}
	}
	for _, resource := range registry.Resources() {
		if len(resource.Parents) != 0 {
			managed[authz.ObjectRelation{Object: resource.OpenFGAType, Relation: authz.RelationParent}] = struct{}{}
		}
	}
	return managed
}

func projectionRelationManaged(managed map[authz.ObjectRelation]struct{}, tuple authz.Tuple) bool {
	objectType, _, found := strings.Cut(tuple.Object, ":")
	if !found {
		return false
	}
	_, ok := managed[authz.ObjectRelation{Object: objectType, Relation: tuple.Relation}]
	return ok
}

func tupleScopedToOrganization(scope projectionScope, tuple authz.Tuple, orgID string) (bool, error) {
	return tupleScopedToOrganizationManaged(scope, tuple, orgID, projectionManagedRelations())
}

func tupleScopedToOrganizationManaged(scope projectionScope, tuple authz.Tuple, orgID string, managed map[authz.ObjectRelation]struct{}) (bool, error) {
	if !projectionRelationManaged(managed, tuple) {
		return false, nil
	}
	objectType, _, found := strings.Cut(tuple.Object, ":")
	if !found {
		return false, fmt.Errorf("%w: malformed projection object %q", ErrInvalidCompilation, tuple.Object)
	}
	if objectType == authz.TypeCatalogItem && projectionObjectBelongsToOrg(tuple.Object, orgID) {
		return true, nil
	}
	if _, ok := scope.Objects[tuple.Object]; ok {
		return true, nil
	}
	if objectType == authz.TypeTeam && tuple.Relation == authz.RelationMember {
		teamID := strings.TrimPrefix(tuple.Object, authz.TypeTeam+":")
		_, ok := scope.Teams[teamID]
		return ok, nil
	}
	if tuple.Relation == authz.RelationParent {
		organization, err := organizationToken(orgID)
		if err != nil {
			return false, err
		}
		if tuple.User == authz.OrgObject(orgID) || tuple.User == "organization:"+organization {
			return true, nil
		}
		if _, ok := scope.Objects[tuple.User]; ok {
			return true, nil
		}
	}
	// Team IDs are resolved through the DB attestation above. The raw tuple is
	// never treated as evidence of its organization.
	if teamID, found := strings.CutPrefix(tuple.User, authz.TypeTeam+":"); found {
		teamID = strings.TrimSuffix(teamID, "#member")
		_, ok := scope.Teams[teamID]
		return ok, nil
	}
	return false, nil
}

func diffProjectionRelationships(desired, actual []authz.Tuple) (ProjectionChanges, error) {
	managed := projectionManagedRelations()
	desiredSet := make(map[authz.Tuple]struct{}, len(desired))
	for _, tuple := range desired {
		if !projectionRelationManaged(managed, tuple) {
			return ProjectionChanges{}, fmt.Errorf("%w: desired tuple outside ModelV2 projection ownership: %+v", ErrInvalidCompilation, tuple)
		}
		desiredSet[tuple] = struct{}{}
	}
	actualSet := make(map[authz.Tuple]struct{}, len(actual))
	for _, tuple := range actual {
		if projectionRelationManaged(managed, tuple) {
			actualSet[tuple] = struct{}{}
		}
	}
	changes := ProjectionChanges{}
	for tuple := range actualSet {
		if _, ok := desiredSet[tuple]; !ok {
			changes.Retract = append(changes.Retract, tuple)
		}
	}
	for tuple := range desiredSet {
		if _, ok := actualSet[tuple]; !ok {
			changes.Grant = append(changes.Grant, tuple)
		}
	}
	changes.Retract = authz.CanonicalTuples(changes.Retract)
	changes.Grant = authz.CanonicalTuples(changes.Grant)
	return changes, nil
}

var (
	ErrProjectionSnapshotChanged = errors.New("iam projection snapshot changed")
	ErrProjectionVerification    = errors.New("iam projection exact verification failed")
	ErrProjectionReadLimit       = errors.New("iam projection tuple read limit exceeded")
)

// ProjectionOptions bounds one organization reconciliation.
type ProjectionOptions struct {
	Owner           string
	LeaseTTL        time.Duration
	BatchTimeout    time.Duration
	BatchSize       int
	ReadPageSize    int
	MaxReadTuples   int
	MaxScopeObjects int
	MaxAttempts     int
	ResolverLimits  ResolverLimits
}

func DefaultProjectionOptions() ProjectionOptions {
	return ProjectionOptions{
		LeaseTTL: 30 * time.Second, BatchTimeout: 5 * time.Second,
		BatchSize: 100, ReadPageSize: 100, MaxReadTuples: 1000000,
		MaxScopeObjects: 100000, MaxAttempts: 2, ResolverLimits: DefaultResolverLimits(),
	}
}

// ProjectionReport summarizes one verified reconciliation or read-only verify.
type ProjectionReport struct {
	OrgID     string
	Revision  int64
	Desired   int
	Added     int
	Deleted   int
	ReadPages int
	Batches   int
	Attempts  int
	Verified  bool
}

// Projector deterministically reconciles one organization at a time.
type Projector struct {
	database *db.DB
	store    *Store
	compiler *Compiler
	writer   OrganizationProjectionWriter
	reader   ProjectionTupleReader
	options  ProjectionOptions
}

func NewProjector(database *db.DB, compiler *Compiler, writer OrganizationProjectionWriter, reader ProjectionTupleReader, options ProjectionOptions) (*Projector, error) {
	if database == nil || database.Pool == nil || compiler == nil || writer == nil || reader == nil {
		return nil, fmt.Errorf("iam projection database, compiler, writer, and reader are required")
	}
	defaults := DefaultProjectionOptions()
	if options.LeaseTTL == 0 {
		options.LeaseTTL = defaults.LeaseTTL
	}
	if options.BatchTimeout == 0 {
		options.BatchTimeout = defaults.BatchTimeout
	}
	if options.BatchSize == 0 {
		options.BatchSize = defaults.BatchSize
	}
	if options.ReadPageSize == 0 {
		options.ReadPageSize = defaults.ReadPageSize
	}
	if options.MaxReadTuples == 0 {
		options.MaxReadTuples = defaults.MaxReadTuples
	}
	if options.MaxScopeObjects == 0 {
		options.MaxScopeObjects = defaults.MaxScopeObjects
	}
	if options.MaxAttempts == 0 {
		options.MaxAttempts = defaults.MaxAttempts
	}
	if options.ResolverLimits == (ResolverLimits{}) {
		options.ResolverLimits = defaults.ResolverLimits
	}
	if options.Owner == "" {
		options.Owner = "iam-projection-" + uuid.NewString()
	}
	if options.LeaseTTL < time.Second || options.LeaseTTL > 5*time.Minute || options.BatchTimeout <= 0 || options.BatchTimeout >= options.LeaseTTL ||
		options.BatchSize <= 0 || options.BatchSize > 100 || options.ReadPageSize <= 0 || options.ReadPageSize > 100 ||
		options.MaxReadTuples <= 0 || options.MaxReadTuples > 1000000 || options.MaxScopeObjects <= 0 || options.MaxScopeObjects > 1000000 ||
		options.MaxAttempts <= 0 || options.MaxAttempts > 5 {
		return nil, fmt.Errorf("iam projection options exceed reviewed bounds: %+v", options)
	}
	if _, err := NewSQLResourceResolver(database.Pool, options.ResolverLimits); err != nil {
		return nil, err
	}
	return &Projector{database: database, store: NewStore(database), compiler: compiler, writer: writer, reader: reader, options: options}, nil
}

type projectionLeaseGuard struct {
	mu    sync.Mutex
	store *Store
	lease ProjectionLease
	ttl   time.Duration
}

func (g *projectionLeaseGuard) current() ProjectionLease {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.lease
}

func (g *projectionLeaseGuard) renew(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	renewed, err := g.store.RenewProjectionLock(ctx, g.lease, g.ttl)
	if err != nil {
		return err
	}
	g.lease = renewed
	return nil
}

func (p *Projector) load(ctx context.Context, orgID string) (ProjectionCompilation, error) {
	return loadProjectionCompilation(ctx, p.store, p.compiler, orgID, p.options.ResolverLimits, p.options.MaxScopeObjects)
}

// ReconcileOrganization converges current state and records status only while fenced.
func (p *Projector) ReconcileOrganization(ctx context.Context, orgID string) (ProjectionReport, error) {
	if !isGlobalMaintenanceWriter(ctx) {
		release, err := acquireGlobalMaintenanceSharedSession(ctx, p.database)
		if err != nil {
			return ProjectionReport{}, err
		}
		defer release()
	}
	lease, err := p.store.AcquireProjectionLock(ctx, orgID, p.options.Owner, p.options.LeaseTTL)
	if err != nil {
		return ProjectionReport{}, err
	}
	guard := &projectionLeaseGuard{store: p.store, lease: lease, ttl: p.options.LeaseTTL}
	defer func() {
		releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = p.store.ReleaseProjectionLock(releaseCtx, guard.current())
	}()
	var report ProjectionReport
	for attempt := 1; attempt <= p.options.MaxAttempts; attempt++ {
		report, err = p.reconcileOnce(ctx, guard)
		report.Attempts = attempt
		if err == nil {
			return report, nil
		}
		if !errors.Is(err, ErrStaleRevision) || attempt == p.options.MaxAttempts {
			break
		}
	}
	failureRevision := report.Revision
	if report.OrgID == "" {
		if status, statusErr := p.store.GetProjectionStatus(context.WithoutCancel(ctx), orgID); statusErr == nil {
			failureRevision = status.DesiredPolicyRevision
		}
	}
	failureCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = p.store.RecordProjectionFailure(failureCtx, guard.current(), failureRevision, err.Error())
	return report, err
}

func (p *Projector) reconcileOnce(ctx context.Context, guard *projectionLeaseGuard) (ProjectionReport, error) {
	projected, err := p.load(ctx, guard.current().OrgID)
	if err != nil {
		return ProjectionReport{}, err
	}
	hashes := projectionHashes(projected.Compilation)
	report := ProjectionReport{OrgID: projected.OrgID, Revision: projected.Revision, Desired: len(projected.DesiredRelationships())}
	if err := guard.renew(ctx); err != nil {
		return report, err
	}
	if err := refreshProjectionDesired(ctx, p.store, guard.current(), projected.Revision, hashes); err != nil {
		return report, err
	}
	actual, pages, err := p.readActual(ctx, projected.OrgID, projected.scope)
	report.ReadPages += pages
	if err != nil {
		return report, err
	}
	changes, err := diffProjectionRelationships(projected.DesiredRelationships(), actual)
	if err != nil {
		return report, err
	}
	_, err = p.applyProjectionChanges(ctx, guard, projected, changes, &report)
	if err != nil {
		return report, err
	}
	actualAfter, pages, err := p.readActual(ctx, projected.OrgID, projected.scope)
	report.ReadPages += pages
	if err != nil {
		return report, err
	}
	remaining, err := diffProjectionRelationships(projected.DesiredRelationships(), actualAfter)
	if err != nil {
		return report, err
	}
	if len(remaining.Retract) != 0 || len(remaining.Grant) != 0 {
		return report, fmt.Errorf("%w: %d missing, %d stale", ErrProjectionVerification, len(remaining.Grant), len(remaining.Retract))
	}
	fresh, err := p.load(ctx, projected.OrgID)
	if err != nil {
		return report, err
	}
	if fresh.fingerprint != projected.fingerprint {
		return report, fmt.Errorf("%w: %w", ErrStaleRevision, ErrProjectionSnapshotChanged)
	}
	if err := guard.renew(ctx); err != nil {
		return report, err
	}
	if err := validateProjectionDesired(ctx, p.store, guard.current(), projected.Revision, hashes); err != nil {
		return report, err
	}
	if err := p.store.RecordProjectionConverged(ctx, guard.current(), projected.Revision, hashes.Document, hashes.Selector, hashes.Publication); err != nil {
		return report, err
	}
	report.Verified = true
	return report, nil
}

func (p *Projector) applyProjectionChanges(ctx context.Context, guard *projectionLeaseGuard, projected ProjectionCompilation, changes ProjectionChanges, report *ProjectionReport) (int, error) {
	batches := 0
	apply := func(tuples []authz.Tuple, remove bool) error {
		for start := 0; start < len(tuples); start += p.options.BatchSize {
			end := min(start+p.options.BatchSize, len(tuples))
			if err := guard.renew(ctx); err != nil {
				return err
			}
			lease := guard.current()
			if err := validateProjectionDesired(ctx, p.store, lease, projected.Revision, projectionHashes(projected.Compilation)); err != nil {
				return err
			}
			batch := tuples[start:end]
			batchCtx, cancel := context.WithTimeout(ctx, p.options.BatchTimeout)
			var err error
			if remove {
				err = p.writer.DeleteTuplesForOrganization(batchCtx, authz.OrgID(projected.OrgID), batch)
			} else {
				err = p.writer.WriteTuplesForOrganization(batchCtx, authz.OrgID(projected.OrgID), batch)
			}
			cancel()
			batches++
			report.Batches++
			if err != nil {
				return err
			}
			if remove {
				report.Deleted += len(batch)
			} else {
				report.Added += len(batch)
			}
		}
		return nil
	}
	// Retraction strictly precedes every grant.
	if err := apply(changes.Retract, true); err != nil {
		return batches, err
	}
	if err := apply(changes.Grant, false); err != nil {
		return batches, err
	}
	return batches, nil
}

func (p *Projector) readActual(ctx context.Context, orgID string, scope projectionScope) ([]authz.Tuple, int, error) {
	var actual []authz.Tuple
	continuation := ""
	seenTokens := map[string]struct{}{}
	total := 0
	pages := 0
	managed := projectionManagedRelations()
	for {
		page, err := p.reader.ReadProjectionTuplePage(ctx, continuation, p.options.ReadPageSize)
		if err != nil {
			return nil, pages, err
		}
		pages++
		if len(page.Tuples) > p.options.ReadPageSize {
			return nil, pages, fmt.Errorf("%w: reader returned %d tuples in a %d page", ErrProjectionReadLimit, len(page.Tuples), p.options.ReadPageSize)
		}
		total += len(page.Tuples)
		if total > p.options.MaxReadTuples {
			return nil, pages, fmt.Errorf("%w: maximum %d", ErrProjectionReadLimit, p.options.MaxReadTuples)
		}
		for _, tuple := range page.Tuples {
			if !projectionRelationManaged(managed, tuple) {
				continue
			}
			scoped, err := tupleScopedToOrganizationManaged(scope, tuple, orgID, managed)
			if err != nil {
				return nil, pages, err
			}
			if scoped {
				actual = append(actual, tuple)
			}
		}
		if page.ContinuationToken == "" {
			return authz.CanonicalTuples(actual), pages, nil
		}
		if page.ContinuationToken == continuation {
			return nil, pages, fmt.Errorf("%w: continuation token did not advance", ErrProjectionReadLimit)
		}
		if _, duplicate := seenTokens[page.ContinuationToken]; duplicate {
			return nil, pages, fmt.Errorf("%w: continuation token loop", ErrProjectionReadLimit)
		}
		seenTokens[page.ContinuationToken] = struct{}{}
		continuation = page.ContinuationToken
	}
}

func (p *Projector) readGlobalActual(ctx context.Context) ([]authz.Tuple, int, error) {
	var actual []authz.Tuple
	continuation := ""
	seenTokens := map[string]struct{}{}
	total := 0
	pages := 0
	managed := projectionManagedRelations()
	for {
		page, err := p.reader.ReadProjectionTuplePage(ctx, continuation, p.options.ReadPageSize)
		if err != nil {
			return nil, pages, err
		}
		pages++
		if len(page.Tuples) > p.options.ReadPageSize {
			return nil, pages, fmt.Errorf("%w: reader returned %d tuples in a %d page", ErrProjectionReadLimit, len(page.Tuples), p.options.ReadPageSize)
		}
		total += len(page.Tuples)
		if total > p.options.MaxReadTuples {
			return nil, pages, fmt.Errorf("%w: maximum %d", ErrProjectionReadLimit, p.options.MaxReadTuples)
		}
		for _, tuple := range page.Tuples {
			if projectionRelationManaged(managed, tuple) {
				actual = append(actual, tuple)
			}
		}
		if page.ContinuationToken == "" {
			return authz.CanonicalTuples(actual), pages, nil
		}
		if page.ContinuationToken == continuation {
			return nil, pages, fmt.Errorf("%w: continuation token did not advance", ErrProjectionReadLimit)
		}
		if _, duplicate := seenTokens[page.ContinuationToken]; duplicate {
			return nil, pages, fmt.Errorf("%w: continuation token loop", ErrProjectionReadLimit)
		}
		seenTokens[page.ContinuationToken] = struct{}{}
		continuation = page.ContinuationToken
	}
}

// VerifyOrganization compares exact current desired/actual state without writes.
func (p *Projector) VerifyOrganization(ctx context.Context, orgID string) (ProjectionReport, error) {
	projected, err := p.load(ctx, orgID)
	if err != nil {
		return ProjectionReport{}, err
	}
	actual, pages, err := p.readActual(ctx, orgID, projected.scope)
	report := ProjectionReport{OrgID: orgID, Revision: projected.Revision, Desired: len(projected.DesiredRelationships()), ReadPages: pages, Attempts: 1}
	if err != nil {
		return report, err
	}
	changes, err := diffProjectionRelationships(projected.DesiredRelationships(), actual)
	if err != nil {
		return report, err
	}
	report.Added = len(changes.Grant)
	report.Deleted = len(changes.Retract)
	fresh, err := p.load(ctx, orgID)
	if err != nil {
		return report, err
	}
	if fresh.fingerprint != projected.fingerprint {
		return report, fmt.Errorf("%w: %w", ErrStaleRevision, ErrProjectionSnapshotChanged)
	}
	report.Verified = len(changes.Retract) == 0 && len(changes.Grant) == 0
	if !report.Verified {
		return report, fmt.Errorf("%w: %d missing, %d stale", ErrProjectionVerification, report.Added, report.Deleted)
	}
	return report, nil
}

type projectionAttestationIndex struct {
	byIRN map[string]ResourceAttestation
}

func projectCompilation(compilation Compilation, attestations []ResourceAttestation) (ProjectionCompilation, error) {
	if _, err := organizationToken(compilation.OrgID); err != nil {
		return ProjectionCompilation{}, err
	}
	index, err := indexProjectionAttestations(compilation.OrgID, attestations)
	if err != nil {
		return ProjectionCompilation{}, err
	}
	projected := ProjectionCompilation{Compilation: compilation}
	rawAccounted := map[authz.Tuple]struct{}{}
	for _, provenance := range compilation.Provenance {
		raw := provenance.Relationship
		rawAccounted[raw] = struct{}{}
		tuple, err := projectIdentityRelationship(compilation.OrgID, provenance, index)
		if err != nil {
			return ProjectionCompilation{}, err
		}
		projected.Relationships = append(projected.Relationships, tuple)
	}
	for _, attestation := range compilation.StructuralParents {
		if attestation.Parent == nil {
			return ProjectionCompilation{}, fmt.Errorf("%w: structural resource %s has no parent", ErrInvalidCompilation, attestation.Resource.IRN)
		}
		raw, tuple, err := projectStructuralRelationship(compilation.OrgID, attestation, index)
		if err != nil {
			return ProjectionCompilation{}, err
		}
		rawAccounted[raw] = struct{}{}
		projected.Relationships = append(projected.Relationships, tuple)
	}
	for _, decision := range compilation.Publications {
		raw, tuple, hasEdge, err := projectPublicationDecision(compilation.OrgID, decision, index)
		if err != nil {
			return ProjectionCompilation{}, err
		}
		if hasEdge {
			rawAccounted[raw] = struct{}{}
			projected.Relationships = append(projected.Relationships, tuple)
		}
	}
	if err := verifyProjectionAccounting(compilation.Relationships, rawAccounted); err != nil {
		return ProjectionCompilation{}, err
	}
	projected.Relationships = authz.CanonicalTuples(projected.Relationships)
	return projected, nil
}

func indexProjectionAttestations(orgID string, attestations []ResourceAttestation) (projectionAttestationIndex, error) {
	index := projectionAttestationIndex{byIRN: map[string]ResourceAttestation{}}
	for _, attestation := range attestations {
		irn, err := validateProjectionAttestation(orgID, attestation)
		if err != nil {
			return projectionAttestationIndex{}, err
		}
		key := irn.String()
		if previous, exists := index.byIRN[key]; exists {
			if !sameProjectionAttestation(previous, attestation) {
				return projectionAttestationIndex{}, fmt.Errorf("%w: ambiguous attestations for %s", ErrInvalidCompilation, key)
			}
			continue
		}
		index.byIRN[key] = attestation
	}
	return index, nil
}

func validateProjectionAttestation(orgID string, attestation ResourceAttestation) (IRN, error) {
	irn, err := ParseIRN(attestation.Resource.IRN)
	if err != nil || irn.WholeType {
		return IRN{}, fmt.Errorf("%w: invalid projection attestation IRN", ErrInvalidCompilation)
	}
	if err := irn.ValidateForOrg(orgID); err != nil {
		return IRN{}, fmt.Errorf("%w: cross-organization projection attestation: %v", ErrInvalidCompilation, err)
	}
	if attestation.Resource.ResourceType != irn.ResourceType || attestation.Resource.ResourceID != irn.ResourceID || attestation.Resource.Organization != irn.Organization {
		return IRN{}, fmt.Errorf("%w: mismatched projection attestation for %s", ErrInvalidCompilation, irn.String())
	}
	if attestation.StoredID == "" || canonicalStoredResourceID(irn.ResourceType, attestation.StoredID) != irn.ResourceID {
		return IRN{}, fmt.Errorf("%w: stable ID mismatch for %s", ErrInvalidCompilation, irn.String())
	}
	if attestation.Ownership != OwnershipOrganization && attestation.Ownership != OwnershipPlatform {
		return IRN{}, fmt.Errorf("%w: unattested ownership for %s", ErrInvalidCompilation, irn.String())
	}
	if irn.ResourceType != "catalog_item" && irn.ResourceType != "template" && attestation.Ownership != OwnershipOrganization {
		return IRN{}, fmt.Errorf("%w: non-publishable resource %s has platform ownership", ErrInvalidCompilation, irn.String())
	}
	return irn, nil
}

func sameProjectionAttestation(a, b ResourceAttestation) bool {
	return a.Resource == b.Resource && a.StoredID == b.StoredID && a.Ownership == b.Ownership
}

func projectIdentityRelationship(orgID string, provenance RelationshipProvenance, index projectionAttestationIndex) (authz.Tuple, error) {
	irn, err := ParseIRN(provenance.Chain.ResourceIRN)
	if err != nil || irn.WholeType {
		return authz.Tuple{}, fmt.Errorf("%w: invalid identity provenance IRN %q", ErrInvalidCompilation, provenance.Chain.ResourceIRN)
	}
	ref, err := irn.ResourceRef(orgID)
	if err != nil {
		return authz.Tuple{}, err
	}
	rawObject, err := projectionRefObject(ref)
	if err != nil {
		return authz.Tuple{}, err
	}
	if provenance.Relationship.Object != rawObject {
		return authz.Tuple{}, fmt.Errorf("%w: identity relationship does not match provenance %s", ErrInvalidCompilation, irn.String())
	}
	tuple := provenance.Relationship
	if irn.ResourceType == "catalog_item" || irn.ResourceType == "template" {
		attestation, ok := index.byIRN[irn.String()]
		if !ok {
			return authz.Tuple{}, fmt.Errorf("%w: missing publishable attestation for %s", ErrInvalidCompilation, irn.String())
		}
		ref, err = ProjectionResourceRef(orgID, irn.ResourceType, attestation.StoredID, attestation.Ownership)
		if err != nil {
			return authz.Tuple{}, err
		}
		tuple.Object, err = projectionRefObject(ref)
		if err != nil {
			return authz.Tuple{}, err
		}
	}
	return tuple, nil
}

func projectStructuralRelationship(orgID string, attestation ResourceAttestation, index projectionAttestationIndex) (authz.Tuple, authz.Tuple, error) {
	irn, err := validateProjectionAttestation(orgID, attestation)
	if err != nil {
		return authz.Tuple{}, authz.Tuple{}, err
	}
	if indexed, ok := index.byIRN[irn.String()]; ok && !sameProjectionAttestation(indexed, attestation) {
		return authz.Tuple{}, authz.Tuple{}, fmt.Errorf("%w: structural attestation mismatch for %s", ErrInvalidCompilation, irn.String())
	}
	rawRef, err := irn.ResourceRef(orgID)
	if err != nil {
		return authz.Tuple{}, authz.Tuple{}, err
	}
	rawObject, _ := projectionRefObject(rawRef)
	parentObject, err := projectionRefObject(*attestation.Parent)
	if err != nil {
		return authz.Tuple{}, authz.Tuple{}, err
	}
	raw := authz.Tuple{User: parentObject, Relation: authz.RelationParent, Object: rawObject}
	projectedObject, err := projectAttestedObject(orgID, irn, attestation)
	if err != nil {
		return authz.Tuple{}, authz.Tuple{}, err
	}
	return raw, authz.Tuple{User: parentObject, Relation: authz.RelationParent, Object: projectedObject}, nil
}

func projectPublicationDecision(orgID string, decision PublicationDecision, index projectionAttestationIndex) (authz.Tuple, authz.Tuple, bool, error) {
	irn, err := NewIRN(orgID, decision.Resource.Kind, decision.Resource.ID)
	if err != nil {
		return authz.Tuple{}, authz.Tuple{}, false, err
	}
	attestation, ok := index.byIRN[irn.String()]
	if !ok {
		return authz.Tuple{}, authz.Tuple{}, false, fmt.Errorf("%w: missing publication attestation for %s", ErrInvalidCompilation, irn.String())
	}
	if decision.Ownership != attestation.Ownership {
		return authz.Tuple{}, authz.Tuple{}, false, fmt.Errorf("%w: publication ownership mismatch for %s", ErrInvalidCompilation, irn.String())
	}
	expectedRaw, err := (authz.PublicationEdge{Resource: decision.Resource, Parent: decision.Parent}).Tuple()
	if err != nil {
		return authz.Tuple{}, authz.Tuple{}, false, err
	}
	projectedRef, err := ProjectionResourceRef(orgID, irn.ResourceType, attestation.StoredID, attestation.Ownership)
	if err != nil {
		return authz.Tuple{}, authz.Tuple{}, false, err
	}
	projectedObject, _ := projectionRefObject(projectedRef)
	parentObject, err := projectionRefObject(decision.Parent)
	if err != nil {
		return authz.Tuple{}, authz.Tuple{}, false, err
	}
	projected := authz.Tuple{User: parentObject, Relation: authz.RelationParent, Object: projectedObject}
	if decision.Edge == nil {
		if decision.Published {
			return authz.Tuple{}, authz.Tuple{}, false, fmt.Errorf("%w: published decision has no edge for %s", ErrInvalidCompilation, irn.String())
		}
		return authz.Tuple{}, authz.Tuple{}, false, nil
	}
	if *decision.Edge != expectedRaw || !decision.Published {
		return authz.Tuple{}, authz.Tuple{}, false, fmt.Errorf("%w: inconsistent publication edge for %s", ErrInvalidCompilation, irn.String())
	}
	return expectedRaw, projected, true, nil
}

func projectAttestedObject(orgID string, irn IRN, attestation ResourceAttestation) (string, error) {
	if irn.ResourceType == "catalog_item" || irn.ResourceType == "template" {
		ref, err := ProjectionResourceRef(orgID, irn.ResourceType, attestation.StoredID, attestation.Ownership)
		if err != nil {
			return "", err
		}
		return projectionRefObject(ref)
	}
	ref, err := irn.ResourceRef(orgID)
	if err != nil {
		return "", err
	}
	return projectionRefObject(ref)
}

func verifyProjectionAccounting(relationships []authz.Tuple, accounted map[authz.Tuple]struct{}) error {
	canonical := authz.CanonicalTuples(relationships)
	if len(canonical) != len(accounted) {
		return fmt.Errorf("%w: compiler relationship accounting mismatch: %d raw, %d explained", ErrInvalidCompilation, len(canonical), len(accounted))
	}
	for _, tuple := range canonical {
		if _, ok := accounted[tuple]; !ok {
			return fmt.Errorf("%w: untracked compiler relationship %+v", ErrInvalidCompilation, tuple)
		}
	}
	return nil
}
