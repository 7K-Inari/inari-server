//go:build integration

package iam

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/authz"
)

type memoryProjectionBackend struct {
	mu          sync.Mutex
	tuples      map[authz.Tuple]struct{}
	operations  []string
	orgWrites   map[string]int
	failWrite   int
	writes      int
	readCalls   int
	beforeRead  func(call int)
	beforeWrite func(ctx context.Context, operation int) error
	afterWrite  func(operation int)
}

func newMemoryProjectionBackend() *memoryProjectionBackend {
	return &memoryProjectionBackend{tuples: map[authz.Tuple]struct{}{}, orgWrites: map[string]int{}}
}

func (m *memoryProjectionBackend) ReadProjectionTuplePage(_ context.Context, token string, pageSize int) (ProjectionTuplePage, error) {
	m.mu.Lock()
	m.readCalls++
	readCall := m.readCalls
	all := make([]authz.Tuple, 0, len(m.tuples))
	for tuple := range m.tuples {
		all = append(all, tuple)
	}
	hook := m.beforeRead
	m.mu.Unlock()
	if hook != nil {
		hook(readCall)
	}
	all = authz.CanonicalTuples(all)
	start := 0
	if token != "" {
		if _, err := fmt.Sscanf(token, "%d", &start); err != nil || start < 0 || start > len(all) {
			return ProjectionTuplePage{}, fmt.Errorf("invalid continuation %q", token)
		}
	}
	end := min(start+pageSize, len(all))
	page := ProjectionTuplePage{Tuples: append([]authz.Tuple(nil), all[start:end]...)}
	if end < len(all) {
		page.ContinuationToken = fmt.Sprintf("%d", end)
	}
	return page, nil
}

func (m *memoryProjectionBackend) WriteTuplesForOrganization(ctx context.Context, orgID authz.OrgID, tuples []authz.Tuple) error {
	return m.write(ctx, orgID, tuples, false)
}

func (m *memoryProjectionBackend) DeleteTuplesForOrganization(ctx context.Context, orgID authz.OrgID, tuples []authz.Tuple) error {
	return m.write(ctx, orgID, tuples, true)
}

func (m *memoryProjectionBackend) write(ctx context.Context, orgID authz.OrgID, tuples []authz.Tuple, remove bool) error {
	m.mu.Lock()
	m.writes++
	operation := m.writes
	before := m.beforeWrite
	if m.failWrite == operation {
		m.mu.Unlock()
		return fmt.Errorf("injected write failure %d", operation)
	}
	m.mu.Unlock()
	if before != nil {
		if err := before(ctx, operation); err != nil {
			return err
		}
	}
	m.mu.Lock()
	op := "grant"
	if remove {
		op = "retract"
	}
	for _, tuple := range tuples {
		m.operations = append(m.operations, op+":"+tuple.Object)
		if remove {
			delete(m.tuples, tuple)
		} else {
			m.tuples[tuple] = struct{}{}
		}
	}
	m.orgWrites[string(orgID)]++
	hook := m.afterWrite
	m.mu.Unlock()
	if hook != nil {
		hook(operation)
	}
	return nil
}

func (m *memoryProjectionBackend) snapshot() []authz.Tuple {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]authz.Tuple, 0, len(m.tuples))
	for tuple := range m.tuples {
		out = append(out, tuple)
	}
	return authz.CanonicalTuples(out)
}

func newMemoryProjector(t *testing.T, fixture *iamStoreFixture, backend *memoryProjectionBackend, mutate ...func(*ProjectionOptions)) *Projector {
	t.Helper()
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	options := DefaultProjectionOptions()
	options.Owner = "memory-" + fixture.orgs[0]
	for _, fn := range mutate {
		fn(&options)
	}
	projector, err := NewProjector(fixture.database, compiler, backend, backend, options)
	if err != nil {
		t.Fatal(err)
	}
	return projector
}

func seedProjectionDefaults(t *testing.T, fixture *iamStoreFixture) {
	t.Helper()
	resolver, err := NewSQLResourceResolver(fixture.database.Pool, DefaultResolverLimits())
	if err != nil {
		t.Fatal(err)
	}
	for _, orgID := range fixture.orgs {
		if _, err := fixture.store.SeedDefaultsAtomic(context.Background(), orgID, resolver); err != nil {
			t.Fatal(err)
		}
	}
}

func TestProjectionIdempotencyPartialWriteRecoveryAndOrgIsolation(t *testing.T) {
	t.Parallel()
	fixture := newIAMStoreFixture(t)
	seedProjectionDefaults(t, fixture)
	backend := newMemoryProjectionBackend()
	projector := newMemoryProjector(t, fixture, backend)
	ctx := context.Background()

	reportB, err := projector.ReconcileOrganization(ctx, fixture.orgs[1])
	if err != nil || !reportB.Verified {
		t.Fatalf("org B projection = %+v, %v", reportB, err)
	}
	beforeB := backend.snapshot()
	orgBWrites := backend.orgWrites[fixture.orgs[1]]
	backend.failWrite = backend.writes + 2
	report, err := projector.ReconcileOrganization(ctx, fixture.orgs[0])
	if err == nil || report.Verified || report.Added == 0 {
		t.Fatalf("partial projection = %+v, %v", report, err)
	}
	backend.failWrite = 0
	report, err = projector.ReconcileOrganization(ctx, fixture.orgs[0])
	if err != nil || !report.Verified {
		t.Fatalf("recovered projection = %+v, %v", report, err)
	}
	for _, tuple := range beforeB {
		found := false
		for _, current := range backend.snapshot() {
			if current == tuple {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("org A work removed org B tuple %+v", tuple)
		}
	}
	if backend.orgWrites[fixture.orgs[1]] != orgBWrites {
		t.Fatalf("org A work mutated org B writer scope: %+v", backend.orgWrites)
	}
	report.Added = 0
	report, err = projector.ReconcileOrganization(ctx, fixture.orgs[0])
	if err != nil || report.Added != 0 || report.Deleted != 0 || !report.Verified {
		t.Fatalf("idempotent projection = %+v, %v", report, err)
	}
	status, err := fixture.store.GetProjectionStatus(ctx, fixture.orgs[0])
	if err != nil || status.State != ProjectionConverged || status.DesiredPolicyRevision != status.AppliedPolicyRevision || status.DesiredDocumentHash != status.AppliedDocumentHash || status.DesiredSelectorHash != status.AppliedSelectorHash || status.DesiredPublicationHash != status.AppliedPublicationHash {
		t.Fatalf("converged status = %+v, %v", status, err)
	}
	verified, err := projector.VerifyOrganization(ctx, fixture.orgs[0])
	if err != nil || !verified.Verified {
		t.Fatalf("read-only verification = %+v, %v", verified, err)
	}
}

func TestProjectionRetractionPrecedesGrant(t *testing.T) {
	t.Parallel()
	fixture := newIAMStoreFixture(t)
	seedProjectionDefaults(t, fixture)
	backend := newMemoryProjectionBackend()
	stale := authz.Tuple{User: "user:user-a", Relation: "deny_clusters_clusters_read", Object: "cluster:cluster-a"}
	backend.tuples[stale] = struct{}{}
	projector := newMemoryProjector(t, fixture, backend, func(options *ProjectionOptions) { options.BatchSize = 1 })
	if _, err := projector.ReconcileOrganization(context.Background(), fixture.orgs[0]); err != nil {
		t.Fatal(err)
	}
	if len(backend.operations) < 2 || backend.operations[0] != "retract:"+stale.Object {
		t.Fatalf("first operation was not stale retraction: %+v", backend.operations[:min(3, len(backend.operations))])
	}
	if _, exists := backend.tuples[stale]; exists {
		t.Fatal("stale tuple survived")
	}
}

func TestProjectionConcurrentApplyRetriesWithoutStaleResurrection(t *testing.T) {
	t.Parallel()
	fixture := newIAMStoreFixture(t)
	seedProjectionDefaults(t, fixture)
	backend := newMemoryProjectionBackend()
	projector := newMemoryProjector(t, fixture, backend, func(options *ProjectionOptions) { options.BatchSize = 1 })
	orgID := fixture.orgs[0]
	backend.afterWrite = func(operation int) {
		if operation != 1 {
			return
		}
		organization, _ := organizationToken(orgID)
		irn, err := NewIRN(orgID, "organization", organization)
		if err != nil {
			t.Error(err)
			return
		}
		bundle := Bundle{
			Policies:     []Policy{{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "concurrent-policy"}, Statements: []Statement{{Sid: "Read", Effect: EffectAllow, Actions: []string{"organization.read"}, Resources: []string{irn.String()}}}}},
			Roles:        []Role{{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "concurrent-role"}, PolicyRefs: []string{"concurrent-policy"}}},
			RoleBindings: []RoleBinding{{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "concurrent-binding"}, RoleRef: "concurrent-role", Subjects: []Subject{{Kind: SubjectUser, Name: "user-a"}}}},
		}
		resolver, err := NewSQLResourceResolver(fixture.database.Pool, DefaultResolverLimits())
		if err != nil {
			t.Error(err)
			return
		}
		if _, err := fixture.store.ApplyBundle(context.Background(), bundle, ApplyOptions{ExpectedRevision: projectionRevision(t, fixture, orgID), Actor: "concurrent-test", Resolver: resolver}); err != nil {
			t.Error(err)
		}
	}
	report, err := projector.ReconcileOrganization(context.Background(), orgID)
	if err != nil || !report.Verified || report.Attempts != 2 || report.Revision != 2 {
		t.Fatalf("concurrent apply reconciliation = %+v, %v", report, err)
	}
	organization, _ := organizationToken(orgID)
	want := authz.Tuple{User: "user:user-a", Relation: "allow_organization_read", Object: "organization:" + organization}
	count := 0
	for _, tuple := range backend.snapshot() {
		if tuple == want {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("new revision tuple count = %d", count)
	}
	if _, err := projector.VerifyOrganization(context.Background(), orgID); err != nil {
		t.Fatalf("stale state survived concurrent apply: %v", err)
	}
}

func TestProjectionSourceFailureRecordsFailedStatus(t *testing.T) {
	t.Parallel()
	fixture := newIAMStoreFixture(t)
	seedProjectionDefaults(t, fixture)
	backend := newMemoryProjectionBackend()
	projector := newMemoryProjector(t, fixture, backend)
	orgID := fixture.orgs[0]
	if _, err := fixture.database.Pool.Exec(context.Background(), `UPDATE organizations SET status='deleted' WHERE id=$1`, orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := projector.ReconcileOrganization(context.Background(), orgID); err == nil {
		t.Fatal("deleted organization source unexpectedly projected")
	}
	status, err := fixture.store.GetProjectionStatus(context.Background(), orgID)
	if err != nil || status.State != ProjectionFailed || status.LockToken != "" || status.LastError == "" {
		t.Fatalf("source failure status = %+v, %v", status, err)
	}
}

func TestProjectionLockLossStopsLaterBatchesAndRecovers(t *testing.T) {
	t.Parallel()
	fixture := newIAMStoreFixture(t)
	seedProjectionDefaults(t, fixture)
	backend := newMemoryProjectionBackend()
	projector := newMemoryProjector(t, fixture, backend, func(options *ProjectionOptions) { options.BatchSize = 1 })
	orgID := fixture.orgs[0]
	var replacement ProjectionLease
	backend.afterWrite = func(operation int) {
		if operation != 1 {
			return
		}
		if _, err := fixture.database.Pool.Exec(context.Background(), `UPDATE iam_projection_status SET lock_expires_at=now()-interval '1 second' WHERE org_id=$1`, orgID); err != nil {
			t.Error(err)
			return
		}
		var err error
		replacement, err = fixture.store.AcquireProjectionLock(context.Background(), orgID, "replacement", time.Minute)
		if err != nil {
			t.Error(err)
		}
	}
	_, err := projector.ReconcileOrganization(context.Background(), orgID)
	if !errors.Is(err, ErrProjectionLockLost) {
		t.Fatalf("lock loss error = %v", err)
	}
	backend.mu.Lock()
	writes := backend.writes
	backend.mu.Unlock()
	if writes != 1 {
		t.Fatalf("writes continued after lock loss: %d", writes)
	}
	if replacement.Token == "" {
		t.Fatal("replacement lease was not acquired")
	}
	status, err := fixture.store.GetProjectionStatus(context.Background(), orgID)
	if err != nil || status.LockToken != replacement.Token {
		t.Fatalf("stale worker released replacement lease: %+v, %v", status, err)
	}
	backend.afterWrite = nil
	if err := fixture.store.ReleaseProjectionLock(context.Background(), replacement); err != nil {
		t.Fatal(err)
	}
	report, err := projector.ReconcileOrganization(context.Background(), orgID)
	if err != nil || !report.Verified {
		t.Fatalf("post-lock-loss recovery = %+v, %v", report, err)
	}
}
