//go:build integration

package iam

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/cache"
	"github.com/7K-Inari/inari-server/internal/testutil"
)

type fakeGlobalMaintenanceFence struct {
	lease *fakeGlobalMaintenanceLease
}

func newFakeGlobalMaintenanceFence() *fakeGlobalMaintenanceFence {
	return &fakeGlobalMaintenanceFence{lease: &fakeGlobalMaintenanceLease{}}
}

func (f *fakeGlobalMaintenanceFence) AcquireGlobalMaintenance(context.Context) (GlobalMaintenanceLease, error) {
	if f == nil || f.lease == nil {
		return nil, ErrGlobalMaintenanceRequired
	}
	return f.lease, nil
}

type fakeGlobalMaintenanceLease struct {
	mu          sync.Mutex
	validations int
	invalid     bool
	hook        func(int)
}

func (l *fakeGlobalMaintenanceLease) RenewGlobalMaintenance(context.Context) error {
	return nil
}

func (l *fakeGlobalMaintenanceLease) ValidateGlobalMaintenance(context.Context) error {
	l.mu.Lock()
	l.validations++
	count := l.validations
	invalid := l.invalid
	hook := l.hook
	l.mu.Unlock()
	if hook != nil {
		hook(count)
	}
	if invalid {
		return fmt.Errorf("global maintenance fence lost")
	}
	return nil
}

func (l *fakeGlobalMaintenanceLease) ReleaseGlobalMaintenance(context.Context) error {
	return nil
}

func TestRebuildAllEmptyDirtyAndOrphanRecovery(t *testing.T) {
	t.Parallel()
	fixture := newIAMStoreFixture(t)
	seedProjectionDefaults(t, fixture)
	backend := newMemoryProjectionBackend()
	platform := authz.Tuple{User: "user:root", Relation: authz.RelationSuperuser, Object: authz.ObjectPlatform}
	raw := authz.Tuple{User: "user:user-a", Relation: "allow_catalog_items_read", Object: "catalog_item:raw/global"}
	orphanRef, err := ProjectionResourceRef("org:retired", "catalog_item", "retired/item", OwnershipPlatform)
	if err != nil {
		t.Fatal(err)
	}
	orphan := authz.Tuple{User: "user:user-a", Relation: "allow_catalog_items_read", Object: mustProjectionObject(t, orphanRef)}
	backend.tuples[platform] = struct{}{}
	backend.tuples[raw] = struct{}{}
	backend.tuples[orphan] = struct{}{}
	projector := newMemoryProjector(t, fixture, backend)
	rebuilder, err := NewRebuilder(projector, RebuildOptions{OrganizationPageSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rebuilder.RebuildAll(context.Background(), nil); !errors.Is(err, ErrGlobalMaintenanceRequired) {
		t.Fatalf("unfenced rebuild = %v", err)
	}
	if len(backend.snapshot()) != 3 {
		t.Fatal("unfenced rebuild mutated actual state")
	}
	fence := newFakeGlobalMaintenanceFence()
	report, err := rebuilder.RebuildAll(context.Background(), fence)
	if err != nil || !report.Verified || report.Added == 0 || report.Deleted != 2 || report.Orphans != 2 {
		t.Fatalf("full rebuild = %+v, %v", report, err)
	}
	actual := backend.snapshot()
	for _, tuple := range []authz.Tuple{raw, orphan} {
		for _, current := range actual {
			if current == tuple {
				t.Fatalf("stale/orphan tuple survived: %+v", tuple)
			}
		}
	}
	foundPlatform := false
	for _, tuple := range actual {
		if tuple == platform {
			foundPlatform = true
		}
	}
	if !foundPlatform {
		t.Fatal("full rebuild removed platform break glass")
	}
	verified, err := rebuilder.VerifyAll(context.Background())
	if err != nil || !verified.Verified {
		t.Fatalf("full verify = %+v, %v", verified, err)
	}
	backend.mu.Lock()
	writes := backend.writes
	backend.mu.Unlock()
	if _, err := rebuilder.RebuildAll(context.Background(), fence); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if backend.writes != writes {
		t.Fatalf("idempotent full rebuild wrote tuples: %d -> %d", writes, backend.writes)
	}
}

func TestRebuildAllConcurrentApplyCannotDeleteNewlyDesiredTuple(t *testing.T) {
	t.Parallel()
	fixture := newIAMStoreFixture(t)
	seedProjectionDefaults(t, fixture)
	if _, err := fixture.database.Pool.Exec(context.Background(), `INSERT INTO catalog_items(id,source,name,snapshot_present) VALUES('global/payments','platform','payments',TRUE)`); err != nil {
		t.Fatal(err)
	}
	backend := newMemoryProjectionBackend()
	projector := newMemoryProjector(t, fixture, backend)
	rebuilder, err := NewRebuilder(projector, RebuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ref, err := ProjectionResourceRef(fixture.orgs[0], "catalog_item", "global/payments", OwnershipPlatform)
	if err != nil {
		t.Fatal(err)
	}
	newlyDesired := authz.Tuple{User: "user:user-a", Relation: "allow_catalog_items_read", Object: mustProjectionObject(t, ref)}
	backend.tuples[newlyDesired] = struct{}{}
	fence := newFakeGlobalMaintenanceFence()
	fence.lease.hook = func(validation int) {
		// One validation follows fence acquisition and one precedes each initial
		// organization load. The fourth is immediately before the first deletion.
		if validation != 4 {
			return
		}
		applyProjectionDirectUserPolicy(t, fixture, fixture.orgs[0], EffectAllow)
		applyProjectionPlatformPublication(t, fixture, fixture.orgs[0])
	}
	if _, err := rebuilder.RebuildAll(context.Background(), fence); !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("concurrent apply rebuild = %v", err)
	}
	if _, exists := backend.tuples[newlyDesired]; !exists {
		t.Fatal("orphan cleanup deleted a newly desired tuple")
	}
	for _, operation := range backend.operations {
		if operation == "retract:"+newlyDesired.Object {
			t.Fatalf("newly desired tuple was retracted: %+v", backend.operations)
		}
	}
	fence.lease.hook = nil
	report, err := rebuilder.RebuildAll(context.Background(), fence)
	if err != nil || !report.Verified {
		t.Fatalf("quiesced retry = %+v, %v", report, err)
	}
	if _, exists := backend.tuples[newlyDesired]; !exists {
		t.Fatal("newly desired tuple did not survive converged retry")
	}
	for _, operation := range backend.operations {
		if operation == "retract:"+newlyDesired.Object {
			t.Fatalf("tuple was deleted and later resurrected: %+v", backend.operations)
		}
	}
}

func TestRebuildAllFenceLossAfterDeleteStopsAndMarksFailed(t *testing.T) {
	t.Parallel()
	fixture := newIAMStoreFixture(t)
	seedProjectionDefaults(t, fixture)
	backend := newMemoryProjectionBackend()
	projector := newMemoryProjector(t, fixture, backend, func(options *ProjectionOptions) { options.BatchSize = 1 })
	for _, id := range []string{"stale/one", "stale/two"} {
		ref, err := ProjectionResourceRef(fixture.orgs[0], "catalog_item", id, OwnershipPlatform)
		if err != nil {
			t.Fatal(err)
		}
		backend.tuples[authz.Tuple{User: "user:user-a", Relation: "allow_catalog_items_read", Object: mustProjectionObject(t, ref)}] = struct{}{}
	}
	rebuilder, err := NewRebuilder(projector, RebuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	fence := newFakeGlobalMaintenanceFence()
	backend.afterWrite = func(operation int) {
		if operation == 1 {
			fence.lease.mu.Lock()
			fence.lease.invalid = true
			fence.lease.mu.Unlock()
		}
	}
	if _, err := rebuilder.RebuildAll(context.Background(), fence); err == nil {
		t.Fatal("fence loss after deletion was not detected")
	}
	backend.mu.Lock()
	writes := backend.writes
	backend.mu.Unlock()
	if writes != 1 {
		t.Fatalf("deletion continued after post-batch fence loss: %d", writes)
	}
	status, err := fixture.store.GetProjectionStatus(context.Background(), fixture.orgs[0])
	if err != nil || status.State != ProjectionFailed {
		t.Fatalf("failed rebuild status = %+v, %v", status, err)
	}
}

func TestRebuildAllBoundedWritesPreventPostReplacementMutation(t *testing.T) {
	for _, mode := range []string{"organization-lease", "global-fence"} {
		t.Run(mode, func(t *testing.T) {
			fixture := newIAMStoreFixture(t)
			seedProjectionDefaults(t, fixture)
			applyProjectionOrganizationBinding(t, fixture, fixture.orgs[0])
			backend := newMemoryProjectionBackend()
			projector := newMemoryProjector(t, fixture, backend, func(options *ProjectionOptions) {
				options.BatchTimeout = 2 * time.Second
				options.LeaseTTL = 5 * time.Second
			})
			if _, err := projector.ReconcileOrganization(context.Background(), fixture.orgs[1]); err != nil {
				t.Fatal(err)
			}
			rebuilder, err := NewRebuilder(projector, RebuildOptions{})
			if err != nil {
				t.Fatal(err)
			}
			fence := newFakeGlobalMaintenanceFence()
			started := make(chan struct{})
			writeCancelled := make(chan struct{})
			release := make(chan struct{})
			var releaseOnce sync.Once
			blockOperation := backend.writes + 1
			backend.beforeWrite = func(ctx context.Context, operation int) error {
				if operation != blockOperation {
					return nil
				}
				close(started)
				select {
				case <-ctx.Done():
					close(writeCancelled)
					return ctx.Err()
				case <-release:
					return nil
				}
			}
			type rebuildResult struct {
				report RebuildReport
				err    error
			}
			result := make(chan rebuildResult, 1)
			go func() {
				report, err := rebuilder.RebuildAll(context.Background(), fence)
				result <- rebuildResult{report: report, err: err}
			}()
			select {
			case <-started:
			case outcome := <-result:
				t.Fatalf("rebuild failed before write: %+v, %v", outcome.report, outcome.err)
			case <-time.After(10 * time.Second):
				t.Fatal("rebuild write did not start")
			}
			orgID := fixture.orgs[0]
			if _, err := fixture.store.DeleteRoleBinding(context.Background(), orgID, "concurrent-binding", projectionRevision(t, fixture, orgID)); err != nil {
				t.Fatal(err)
			}
			if mode == "global-fence" {
				fence.lease.mu.Lock()
				fence.lease.invalid = true
				fence.lease.mu.Unlock()
			}
			if _, err := fixture.database.Pool.Exec(context.Background(), `UPDATE iam_projection_status SET lock_expires_at=now()-interval '1 second' WHERE org_id=$1`, orgID); err != nil {
				t.Fatal(err)
			}
			replacement := newMemoryProjector(t, fixture, backend)
			if _, err := replacement.ReconcileOrganization(context.Background(), orgID); err != nil {
				t.Fatal(err)
			}
			afterReplacement := backend.snapshot()
			select {
			case <-writeCancelled:
			case <-time.After(3 * time.Second):
			}
			releaseOnce.Do(func() { close(release) })
			select {
			case outcome := <-result:
				if outcome.err == nil {
					t.Fatalf("stale rebuild unexpectedly converged: %+v", outcome.report)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("stale rebuild did not finish")
			}
			releaseOnce.Do(func() { close(release) })
			if after := backend.snapshot(); !reflect.DeepEqual(afterReplacement, after) {
				changes, _ := diffProjectionRelationships(afterReplacement, after)
				t.Fatalf("late write mutated replacement state: %d missing, %d stale", len(changes.Grant), len(changes.Retract))
			}
			if report, err := rebuilder.VerifyAll(context.Background()); err != nil || !report.Verified {
				t.Fatalf("replacement state is not exact: %+v, %v", report, err)
			}
		})
	}
}

func TestRebuildAllRevalidatesUnionAfterFinalActualRead(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	seedProjectionDefaults(t, fixture)
	backend := newMemoryProjectionBackend()
	projector := newMemoryProjector(t, fixture, backend)
	rebuilder, err := NewRebuilder(projector, RebuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	backend.beforeRead = func(call int) {
		if call != 2 {
			return
		}
		if _, err := fixture.database.Pool.Exec(context.Background(), `INSERT INTO clusters(id,org_id,name,state) VALUES('cluster-late',$1,'cluster-late','active')`, fixture.orgs[0]); err != nil {
			t.Error(err)
		}
	}
	if report, err := rebuilder.RebuildAll(context.Background(), newFakeGlobalMaintenanceFence()); !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("final-read drift rebuild = %+v, %v", report, err)
	}
	backend.beforeRead = nil
	report, err := rebuilder.RebuildAll(context.Background(), newFakeGlobalMaintenanceFence())
	if err != nil || !report.Verified {
		t.Fatalf("fresh retry = %+v, %v", report, err)
	}
	verified, err := rebuilder.VerifyAll(context.Background())
	if err != nil || !verified.Verified {
		t.Fatalf("final exact verify = %+v, %v", verified, err)
	}
}

func applyProjectionOrganizationBinding(t *testing.T, fixture *iamStoreFixture, orgID string) {
	t.Helper()
	organization, _ := organizationToken(orgID)
	irn, err := NewIRN(orgID, "organization", organization)
	if err != nil {
		t.Fatal(err)
	}
	bundle := Bundle{
		Policies:     []Policy{{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "concurrent-policy"}, Statements: []Statement{{Sid: "Read", Effect: EffectAllow, Actions: []string{"organization.read"}, Resources: []string{irn.String()}}}}},
		Roles:        []Role{{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "concurrent-role"}, PolicyRefs: []string{"concurrent-policy"}}},
		RoleBindings: []RoleBinding{{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "concurrent-binding"}, RoleRef: "concurrent-role", Subjects: []Subject{{Kind: SubjectUser, Name: "user-a"}}}},
	}
	resolver, err := NewSQLResourceResolver(fixture.database.Pool, DefaultResolverLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.store.ApplyBundle(context.Background(), bundle, ApplyOptions{ExpectedRevision: projectionRevision(t, fixture, orgID), Actor: "rebuild-fence-test", Resolver: resolver}); err != nil {
		t.Fatal(err)
	}
}

func TestRebuildAllTargetLeaseExpiresImmediatelyBeforeWrite(t *testing.T) {
	for _, operation := range []string{"grant", "delete"} {
		t.Run(operation, func(t *testing.T) {
			fixture := newIAMStoreFixture(t)
			seedProjectionDefaults(t, fixture)
			backend := newMemoryProjectionBackend()
			projector := newMemoryProjector(t, fixture, backend, func(options *ProjectionOptions) {
				options.LeaseTTL = 3 * time.Second
				options.BatchTimeout = 100 * time.Millisecond
			})
			ctx := context.Background()
			if operation == "delete" {
				if _, err := projector.ReconcileOrganization(ctx, fixture.orgs[0]); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := projector.ReconcileOrganization(ctx, fixture.orgs[1]); err != nil {
				t.Fatal(err)
			}
			if operation == "delete" {
				organization, _ := organizationToken(fixture.orgs[0])
				backend.tuples[authz.Tuple{User: "user:user-a", Relation: "deny_organization_read", Object: "organization:" + organization}] = struct{}{}
			}
			rebuilder, err := NewRebuilder(projector, RebuildOptions{})
			if err != nil {
				t.Fatal(err)
			}
			fence := newFakeGlobalMaintenanceFence()
			var once sync.Once
			var hookErr error
			var afterReplacement []authz.Tuple
			replacementWrites := 0
			fence.lease.hook = func(validation int) {
				if validation != 5 {
					return
				}
				once.Do(func() {
					orgID := fixture.orgs[0]
					if _, err := fixture.database.Pool.Exec(ctx, `UPDATE organizations SET status='deleting' WHERE id=$1`, orgID); err != nil {
						hookErr = err
						return
					}
					// Let the just-renewed three-second target lease expire naturally
					// after union validation and before the target writer call.
					time.Sleep(3100 * time.Millisecond)
					replacement := newMemoryProjector(t, fixture, backend)
					if _, err := replacement.ReconcileOrganization(ctx, orgID); err != nil {
						hookErr = err
						return
					}
					afterReplacement = backend.snapshot()
					replacementWrites = backend.writes
				})
			}
			type rebuildResult struct {
				report RebuildReport
				err    error
			}
			result := make(chan rebuildResult, 1)
			go func() {
				report, err := rebuilder.RebuildAll(ctx, fence)
				result <- rebuildResult{report: report, err: err}
			}()
			select {
			case outcome := <-result:
				if outcome.err == nil {
					t.Fatalf("stale rebuild unexpectedly converged: %+v", outcome.report)
				}
			case <-time.After(30 * time.Second):
				t.Fatal("natural-TTL rebuild did not finish")
			}
			if hookErr != nil {
				t.Fatal(hookErr)
			}
			if afterReplacement == nil {
				t.Fatal("replacement did not converge during natural TTL delay")
			}
			if backend.writes != replacementWrites {
				t.Fatalf("stale %s writer ran after replacement: %d -> %d", operation, replacementWrites, backend.writes)
			}
			if after := backend.snapshot(); !reflect.DeepEqual(afterReplacement, after) {
				changes, _ := diffProjectionRelationships(afterReplacement, after)
				t.Fatalf("late %s changed exact state: %d missing, %d stale", operation, len(changes.Grant), len(changes.Retract))
			}
			verified, err := rebuilder.VerifyAll(ctx)
			if err != nil || !verified.Verified || verified.Added != 0 || verified.Deleted != 0 {
				t.Fatalf("natural-TTL final verify = %+v, %v", verified, err)
			}
			status, err := fixture.store.GetProjectionStatus(ctx, fixture.orgs[0])
			if err != nil || status.State != ProjectionConverged || status.LockToken != "" || status.AppliedPolicyRevision != status.DesiredPolicyRevision || status.AppliedDocumentHash != status.DesiredDocumentHash {
				t.Fatalf("stale rebuild overwrote replacement status: %+v, %v", status, err)
			}
		})
	}
}

func TestRebuildAllRealOpenFGAEmptyStoreAndDirtyRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	fixture := newIAMStoreFixture(t)
	seedProjectionDefaults(t, fixture)
	teamID := fixture.teamIDs[fixture.orgs[0]]["org-admins"]
	if _, err := fixture.database.Pool.Exec(ctx, `INSERT INTO team_memberships(org_id,team_id,user_id) VALUES($1,$2,'user-a')`, fixture.orgs[0], teamID); err != nil {
		t.Fatal(err)
	}
	endpoint, err := testutil.SharedOpenFGA(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	if !strings.HasPrefix(endpoint, "http://") && !strings.HasPrefix(endpoint, "https://") {
		endpoint = "http://" + endpoint
	}
	storeName := fmt.Sprintf("iam-rebuild-%d", time.Now().UnixNano())
	fga, err := authz.NewOpenFGAStoreV2(ctx, endpoint, storeName)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := NewProjectionOpenFGAReader(ctx, endpoint, storeName)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := NewScopedProjectionWriter(authz.NewInvalidatingStore(fga, cache.NewMemory(10000), "memory"))
	if err != nil {
		t.Fatal(err)
	}
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	options := DefaultProjectionOptions()
	options.Owner = "rebuild-openfga"
	projector, err := NewProjector(fixture.database, compiler, writer, reader, options)
	if err != nil {
		t.Fatal(err)
	}
	rebuilder, err := NewRebuilder(projector, RebuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	fence := newFakeGlobalMaintenanceFence()
	report, err := rebuilder.RebuildAll(ctx, fence)
	if err != nil || !report.Verified || report.Added == 0 {
		t.Fatalf("empty-store rebuild = %+v, %v", report, err)
	}
	resolver, err := authz.NewOrganizationStoreResolver(fga)
	if err != nil {
		t.Fatal(err)
	}
	semantic, err := authz.NewDirectSemanticAuthorizer(resolver)
	if err != nil {
		t.Fatal(err)
	}
	orgToken, _ := organizationToken(fixture.orgs[0])
	request := authz.CheckRequest{OrgID: authz.OrgID(fixture.orgs[0]), Subject: authz.Subject{OrgID: authz.OrgID(fixture.orgs[0]), UserID: "user-a"}, Action: "organization.read", Resource: authz.ResourceRef{OrgID: authz.OrgID(fixture.orgs[0]), Kind: "organization", ID: orgToken}}
	allowed, err := semantic.Check(ctx, request)
	if err != nil || !allowed {
		t.Fatalf("empty-store membership/compiler Check = %t, %v", allowed, err)
	}
	decisions, err := semantic.BatchCheck(ctx, authz.BatchCheckRequest{OrgID: request.OrgID, Subject: request.Subject, Action: request.Action, ResourceKind: "organization", Candidates: []authz.ResourceRef{request.Resource}})
	if err != nil || len(decisions) != 1 || !decisions[0].Allowed {
		t.Fatalf("empty-store BatchCheck = %+v, %v", decisions, err)
	}
	verified, err := rebuilder.VerifyAll(ctx)
	if err != nil || !verified.Verified {
		t.Fatalf("empty-store exact verify = %+v, %v", verified, err)
	}
	beforeB := readProjectionOrgTuples(t, ctx, projector, fixture.orgs[1])
	raw := authz.Tuple{User: "user:user-a", Relation: "allow_catalog_items_read", Object: "catalog_item:raw/orphan"}
	platform := authz.Tuple{User: "user:root", Relation: authz.RelationSuperuser, Object: authz.ObjectPlatform}
	if err := fga.WriteTuples(ctx, []authz.Tuple{raw, platform}); err != nil {
		t.Fatal(err)
	}
	if _, err := rebuilder.RebuildOrganization(ctx, fixture.orgs[0]); err != nil {
		t.Fatal(err)
	}
	if afterB := readProjectionOrgTuples(t, ctx, projector, fixture.orgs[1]); !reflect.DeepEqual(beforeB, afterB) {
		t.Fatalf("per-org rebuild changed B:\nbefore=%+v\nafter=%+v", beforeB, afterB)
	}
	if _, err := rebuilder.RebuildAll(ctx, fence); err != nil {
		t.Fatal(err)
	}
	actual, err := fga.ReadAllTuples(ctx)
	if err != nil {
		t.Fatal(err)
	}
	foundRaw, foundPlatform := false, false
	for _, tuple := range actual {
		foundRaw = foundRaw || tuple == raw
		foundPlatform = foundPlatform || tuple == platform
	}
	if foundRaw || !foundPlatform {
		t.Fatalf("dirty full recovery raw=%t platform=%t", foundRaw, foundPlatform)
	}
}
