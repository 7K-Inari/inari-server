//go:build integration

package iam

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/types"
	"github.com/jackc/pgx/v5"
)

func TestReprojectionGlobalCatalogEventFansOutAndRepeatedDeliveryIsNoop(t *testing.T) {
	t.Parallel()
	fixture := newIAMStoreFixture(t)
	seedProjectionDefaults(t, fixture)
	backend := newMemoryProjectionBackend()
	projector := newMemoryProjector(t, fixture, backend)
	handler, err := NewReprojectionHandler(projector, ReprojectionOptions{OrganizationPageSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	event := projectionOutboxEvent(t, "platform", types.EventCatalogItemUpserted, types.CatalogItemPayload{ItemID: "global/item", Source: "platform"})
	if err := handler.Handle(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	for _, orgID := range fixture.orgs {
		status, err := fixture.store.GetProjectionStatus(context.Background(), orgID)
		if err != nil || status.State != ProjectionConverged {
			t.Fatalf("global event %s status = %+v, %v", orgID, status, err)
		}
	}
	backend.mu.Lock()
	writes := backend.writes
	backend.mu.Unlock()
	event.ID = 1 // older delivery still re-reads current state and never rolls back.
	if err := handler.Handle(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if backend.writes != writes {
		t.Fatalf("repeated converged delivery wrote tuples: %d -> %d", writes, backend.writes)
	}
}

func TestReprojectionRejectsCrossOrgPayloadWithoutWrites(t *testing.T) {
	t.Parallel()
	fixture := newIAMStoreFixture(t)
	seedProjectionDefaults(t, fixture)
	backend := newMemoryProjectionBackend()
	projector := newMemoryProjector(t, fixture, backend)
	handler, err := NewReprojectionHandler(projector, ReprojectionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	event := projectionOutboxEvent(t, fixture.orgs[0], types.EventCapabilitiesIngested, types.CapabilitiesIngestedPayload{OrgID: fixture.orgs[1], ClusterID: "cluster-a"})
	if err := handler.Handle(context.Background(), event); !audit.IsPermanent(err) {
		t.Fatalf("cross-org payload error = %v", err)
	}
	if len(backend.snapshot()) != 0 {
		t.Fatal("invalid payload caused projection writes")
	}
}

func TestReprojectionTypedSelectorTracksDisappearanceWithoutRevisionBump(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fixture := newIAMStoreFixture(t)
	seedProjectionDefaults(t, fixture)
	if _, err := fixture.database.Pool.Exec(ctx, `INSERT INTO catalog_items(id,source,name,snapshot_present) VALUES('global/selected','platform','selected',TRUE)`); err != nil {
		t.Fatal(err)
	}
	orgID := fixture.orgs[0]
	selector := &ResourceSelector{ResourceType: "catalog_item", Source: "platform"}
	bundle := Bundle{
		Policies:     []Policy{{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "selected-policy"}, Statements: []Statement{{Sid: "Read", Effect: EffectAllow, Actions: []string{"catalog.items.read"}, ResourceSelector: selector}}}},
		Roles:        []Role{{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "selected-role"}, PolicyRefs: []string{"selected-policy"}}},
		RoleBindings: []RoleBinding{{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "selected-binding"}, RoleRef: "selected-role", Subjects: []Subject{{Kind: SubjectUser, Name: "user-a"}}}},
	}
	resolver, err := NewSQLResourceResolver(fixture.database.Pool, DefaultResolverLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.store.ApplyBundle(ctx, bundle, ApplyOptions{ExpectedRevision: projectionRevision(t, fixture, orgID), Actor: "selector-test", Resolver: resolver}); err != nil {
		t.Fatal(err)
	}
	publication := ResourcePolicy{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "selected-platform-publication"}, Statements: []ResourcePolicyStatement{{Sid: "Publish", Effect: EffectAllow, Action: "catalog.items.publish", ResourceSelector: selector}}}
	if _, err := fixture.store.ApplyPlatformResourcePolicy(ctx, publication, ApplyOptions{ExpectedRevision: projectionRevision(t, fixture, orgID), Actor: "curator", Resolver: resolver}); err != nil {
		t.Fatal(err)
	}
	backend := newMemoryProjectionBackend()
	projector := newMemoryProjector(t, fixture, backend)
	handler, err := NewReprojectionHandler(projector, ReprojectionOptions{DocumentEventTypes: []string{"iam.bundle.applied"}})
	if err != nil {
		t.Fatal(err)
	}
	event := projectionOutboxEvent(t, orgID, "iam.bundle.applied", map[string]any{"revision": 1})
	ref, err := ProjectionResourceRef(orgID, "catalog_item", "global/selected", OwnershipPlatform)
	if err != nil {
		t.Fatal(err)
	}
	object := mustProjectionObject(t, ref)
	countObject := func() int {
		count := 0
		for _, tuple := range backend.snapshot() {
			if tuple.Object == object {
				count++
			}
		}
		return count
	}
	if err := handler.Handle(ctx, event); err != nil {
		t.Fatal(err)
	}
	if countObject() != 2 {
		t.Fatalf("selected identity/publication tuples = %d, want 2", countObject())
	}
	before, err := fixture.store.GetProjectionStatus(ctx, orgID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.database.Pool.Exec(ctx, `UPDATE catalog_items SET snapshot_present=FALSE WHERE id='global/selected'`); err != nil {
		t.Fatal(err)
	}
	event.ID = 0 // out-of-order delivery must still remove disappeared current matches.
	if err := handler.Handle(ctx, event); err != nil {
		t.Fatal(err)
	}
	if countObject() != 0 {
		t.Fatalf("disappeared selection left %d tuples", countObject())
	}
	after, err := fixture.store.GetProjectionStatus(ctx, orgID)
	if err != nil || after.AppliedPolicyRevision != before.AppliedPolicyRevision || after.AppliedSelectorHash == before.AppliedSelectorHash || after.AppliedPublicationHash == before.AppliedPublicationHash {
		t.Fatalf("same-revision selector reprojection status before=%+v after=%+v err=%v", before, after, err)
	}
	if _, err := fixture.database.Pool.Exec(ctx, `UPDATE catalog_items SET snapshot_present=TRUE WHERE id='global/selected'`); err != nil {
		t.Fatal(err)
	}
	if err := handler.Handle(ctx, event); err != nil {
		t.Fatal(err)
	}
	if countObject() != 2 {
		t.Fatalf("future reappearing selection tuples = %d", countObject())
	}
	if _, err := fixture.database.Pool.Exec(ctx, `UPDATE catalog_items SET snapshot_present=FALSE WHERE id='global/selected'`); err != nil {
		t.Fatal(err)
	}
	if err := handler.Handle(ctx, event); err != nil {
		t.Fatal(err)
	}
	if countObject() != 0 {
		t.Fatal("stale selection resurrected")
	}
	if _, err := projector.VerifyOrganization(ctx, orgID); err != nil {
		t.Fatal(err)
	}
}

func TestReprojectionScaffoldRunCreatedAndReaped(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fixture := newIAMStoreFixture(t)
	seedProjectionDefaults(t, fixture)
	if _, err := fixture.database.Pool.Exec(ctx, `INSERT INTO catalog_items(id,source,name,snapshot_present) VALUES('template:projection','template','projection',TRUE)`); err != nil {
		t.Fatal(err)
	}
	orgID := fixture.orgs[0]
	runID := "run:projection-1"
	if _, err := fixture.database.Pool.Exec(ctx, `INSERT INTO scaffold_runs(id,org_id,template_item_id,template_version,display_name,phase) VALUES($1,$2,'template:projection','1','projection','pending')`, runID, orgID); err != nil {
		t.Fatal(err)
	}
	backend := newMemoryProjectionBackend()
	projector := newMemoryProjector(t, fixture, backend)
	handler, err := NewReprojectionHandler(projector, ReprojectionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	created := projectionOutboxEvent(t, orgID, types.EventScaffoldRunCreated, types.ScaffoldRunPayload{OrgID: orgID, RunID: runID, Phase: "pending"})
	if err := handler.Handle(ctx, created); err != nil {
		t.Fatal(err)
	}
	object, err := (authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: "scaffold_run", ID: "projection-1"}).OpenFGAObject()
	if err != nil {
		t.Fatal(err)
	}
	organization, _ := organizationToken(orgID)
	parent := authz.Tuple{User: "organization:" + organization, Relation: authz.RelationParent, Object: object}
	assertParentCount := func(want int) {
		count := 0
		for _, tuple := range backend.snapshot() {
			if tuple == parent {
				count++
			}
		}
		if count != want {
			t.Fatalf("scaffold parent count = %d, want %d", count, want)
		}
	}
	assertParentCount(1)
	if err := fixture.database.WithTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM scaffold_runs WHERE id=$1`, runID); err != nil {
			return err
		}
		return audit.AppendOutbox(ctx, tx, orgID, types.EventScaffoldRunReaped, types.ScaffoldRunPayload{OrgID: orgID, RunID: runID, Phase: "completed"})
	}); err != nil {
		t.Fatal(err)
	}
	reaped := projectionOutboxEvent(t, orgID, types.EventScaffoldRunReaped, types.ScaffoldRunPayload{OrgID: orgID, RunID: runID, Phase: "completed"})
	if err := handler.Handle(ctx, reaped); err != nil {
		t.Fatal(err)
	}
	assertParentCount(0)
	if _, err := projector.VerifyOrganization(ctx, orgID); err != nil {
		t.Fatal(err)
	}
}

func TestReprojectionOutboxWorkerRetriesPartialProjection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fixture := newIAMStoreFixture(t)
	seedProjectionDefaults(t, fixture)
	backend := newMemoryProjectionBackend()
	backend.failWrite = 1
	projector := newMemoryProjector(t, fixture, backend)
	handler, err := NewReprojectionHandler(projector, ReprojectionOptions{DocumentEventTypes: []string{"iam.bundle.applied"}})
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]any{"revision": projectionRevision(t, fixture, fixture.orgs[0])})
	var eventID int64
	if err := fixture.database.WithTx(ctx, func(tx pgx.Tx) error {
		if err := audit.AppendOutbox(ctx, tx, fixture.orgs[0], "iam.bundle.applied", json.RawMessage(payload)); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT max(id) FROM outbox WHERE org_id=$1 AND event_type='iam.bundle.applied'`, fixture.orgs[0]).Scan(&eventID)
	}); err != nil {
		t.Fatal(err)
	}
	worker, err := audit.NewWorker(ctx, fixture.database, time.Second, []audit.NamedHandler{audit.Named("iam-projection-test", handler)},
		audit.WithWorkerListener(false), audit.WithWorkerRetryBounds(time.Millisecond, time.Millisecond), audit.WithJitterSource(func() float64 { return 0 }))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := worker.DeliverOnce(ctx); err != nil {
		t.Fatal(err)
	}
	var status string
	var attempts int
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT status,attempts FROM outbox_deliveries WHERE outbox_event_id=$1 AND handler_name='iam-projection-test'`, eventID).Scan(&status, &attempts); err != nil {
		t.Fatal(err)
	}
	if status != "retry" || attempts != 1 {
		t.Fatalf("failed delivery = %s/%d", status, attempts)
	}
	backend.failWrite = 0
	if _, err := worker.DeliverOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT status,attempts FROM outbox_deliveries WHERE outbox_event_id=$1 AND handler_name='iam-projection-test'`, eventID).Scan(&status, &attempts); err != nil {
		t.Fatal(err)
	}
	if status != "delivered" || attempts != 2 {
		t.Fatalf("recovered delivery = %s/%d", status, attempts)
	}
	projectionStatus, err := fixture.store.GetProjectionStatus(ctx, fixture.orgs[0])
	if err != nil || projectionStatus.State != ProjectionConverged {
		t.Fatalf("outbox recovery projection = %+v, %v", projectionStatus, err)
	}
	if report, err := projector.VerifyOrganization(ctx, fixture.orgs[0]); err != nil || !report.Verified {
		t.Fatalf("outbox recovered state = %+v, %v", report, err)
	}
}
