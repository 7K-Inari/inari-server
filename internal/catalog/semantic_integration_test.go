//go:build integration

package catalog

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/capabilities"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/7K-Inari/inari-server/internal/types"
)

func TestSemanticStoredCandidatesAttestOwnershipAndExcludeLegacyDiscovery(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES
		('org:a','a','A','kc-a'),('org:b','b','B','kc-b');
		INSERT INTO clusters(id,org_id,name,state) VALUES
		('cluster:a','org:a','a','active'),('cluster:b','org:b','b','active'),
		('cluster:retired','org:a','retired','decommissioned');
		INSERT INTO catalog_items(id,org_id,source,name,display_name,snapshot_present) VALUES
		('global/shared',NULL,'platform','shared','Shared',TRUE),
		('component:a','org:a','curated','same','A same',TRUE),
		('component:b','org:b','curated','same','B same',TRUE),
		('template/global',NULL,'template','template','Template',TRUE),
		('global/inactive',NULL,'platform','inactive','Inactive',FALSE),
		('discovered:cluster:a:crd/widgets.acme.io',NULL,'discovered','widgets','Widgets',TRUE)`); err != nil {
		t.Fatal(err)
	}
	store := NewStore()
	global, err := store.getSemanticCandidate(ctx, database.Pool, "org:a", "catalog_item", "global/shared")
	if err != nil {
		t.Fatal(err)
	}
	wantGlobal, err := iam.ProjectionResourceRef("org:a", "catalog_item", "global/shared", iam.OwnershipPlatform)
	if err != nil {
		t.Fatal(err)
	}
	if global.Resource != wantGlobal {
		t.Fatalf("NULL org attestation = %+v, want platform ref %+v", global.Resource, wantGlobal)
	}
	owned, err := store.getSemanticCandidate(ctx, database.Pool, "org:a", "catalog_item", "component:a")
	if err != nil {
		t.Fatal(err)
	}
	wantOwned, err := iam.ProjectionResourceRef("org:a", "catalog_item", "component:a", iam.OwnershipOrganization)
	if err != nil {
		t.Fatal(err)
	}
	if owned.Resource != wantOwned {
		t.Fatalf("exact org attestation = %+v, want organization ref %+v", owned.Resource, wantOwned)
	}
	if _, err := store.getSemanticCandidate(ctx, database.Pool, "org:a", "catalog_item", "component:b"); !errors.Is(err, ErrItemNotFound) {
		t.Fatalf("cross-org exact item error = %v, want ErrItemNotFound", err)
	}
	if _, err := store.getSemanticCandidate(ctx, database.Pool, "org:a", "catalog_item", "template/global"); !errors.Is(err, ErrItemNotFound) {
		t.Fatalf("template as catalog_item error = %v, want ErrItemNotFound", err)
	}
	template, err := store.getSemanticCandidate(ctx, database.Pool, "org:a", "template", "template/global")
	if err != nil {
		t.Fatal(err)
	}
	wantTemplate, err := iam.ProjectionResourceRef("org:a", "template", "template/global", iam.OwnershipPlatform)
	if err != nil {
		t.Fatal(err)
	}
	if template.Resource != wantTemplate {
		t.Fatalf("template ref = %+v, want %+v", template.Resource, wantTemplate)
	}

	items, err := store.listSemanticCandidates(ctx, database.Pool, "org:a", "catalog_item", types.CatalogListOptions{}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("stored candidates = %+v, want global and org A only", items)
	}
	for _, candidate := range items {
		if candidate.Item.ID == "component:b" || candidate.Item.ID == "template/global" || candidate.Item.Source == types.CatalogSourceDiscovered {
			t.Fatalf("forbidden stored candidate leaked: %+v", candidate)
		}
	}

	cluster, err := store.semanticClusterRef(ctx, database.Pool, "org:a", "a")
	if err != nil {
		t.Fatal(err)
	}
	wantCluster := authz.ResourceRef{OrgID: "org:a", Kind: "cluster", ID: "a"}
	if cluster != wantCluster {
		t.Fatalf("cluster ref = %+v, want %+v", cluster, wantCluster)
	}
	if _, err := store.semanticClusterRef(ctx, database.Pool, "org:a", "b"); !errors.Is(err, ErrItemNotFound) {
		t.Fatalf("cross-org cluster error = %v, want ErrItemNotFound", err)
	}
	if _, err := store.semanticClusterRef(ctx, database.Pool, "org:a", "retired"); !errors.Is(err, ErrItemNotFound) {
		t.Fatalf("inactive cluster error = %v, want ErrItemNotFound", err)
	}
}

func TestSemanticServiceRequiresPublicationBeforeIdentity(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES ('org:a','a','A','kc-a');
		INSERT INTO catalog_items(id,source,name,snapshot_present) VALUES ('global/shared','platform','shared',TRUE);
		INSERT INTO catalog_item_versions(item_id,version) VALUES ('global/shared','1.0.0')`); err != nil {
		t.Fatal(err)
	}
	authorizer := &fakeSemanticAuthorizer{}
	authorizer.check = func(request authz.CheckRequest) (bool, error) {
		return request.Action == "organization.read" || request.Action == "catalog.items.read", nil
	}
	publication := &fakePublicationChecker{published: func(_, _ authz.ResourceRef) (bool, error) { return true, nil }}
	legacy := NewService(database, NewStore(), nil, audit.NewStore(), nil)
	service, err := NewSemanticService(legacy, capabilities.NewStore(), authorizer, publication)
	if err != nil {
		t.Fatal(err)
	}
	subject := authz.Subject{OrgID: "org:a", UserID: "user-a"}
	item, err := service.GetItem(ctx, subject, "org:a", "", "global/shared")
	if err != nil {
		t.Fatal(err)
	}
	if item.ID != "global/shared" || len(item.Versions) != 1 {
		t.Fatalf("authorized item = %+v", item)
	}
	wantRef, err := iam.ProjectionResourceRef("org:a", "catalog_item", "global/shared", iam.OwnershipPlatform)
	if err != nil {
		t.Fatal(err)
	}
	var resourceChecked bool
	for _, request := range authorizer.checks {
		if request.Resource.Kind == "catalog_item" {
			resourceChecked = true
			if request.Resource != wantRef || request.Action != "catalog.items.read" || request.Subject != subject {
				t.Fatalf("identity request = %+v, want projected read", request)
			}
		}
	}
	if !resourceChecked {
		t.Fatal("published item did not reach semantic identity Check")
	}

	publication.published = func(_, _ authz.ResourceRef) (bool, error) { return false, nil }
	authorizer.checks = nil
	if _, err := service.GetItem(ctx, subject, "org:a", "", "global/shared"); !errors.Is(err, ErrItemNotFound) {
		t.Fatalf("unpublished identity allow error = %v, want ErrItemNotFound", err)
	}
	for _, request := range authorizer.checks {
		if request.Resource.Kind == "catalog_item" {
			t.Fatalf("unpublished item reached identity Check: %+v", request)
		}
	}
}

func TestSemanticListPaginationBoundsAndDeniedProgress(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES ('org:a','a','A','kc-a')`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 101; i++ {
		id := fmt.Sprintf("global/item-%03d", i)
		if _, err := database.Pool.Exec(ctx, `INSERT INTO catalog_items(id,source,name,snapshot_present) VALUES ($1,'platform',$2,TRUE)`, id, fmt.Sprintf("item-%03d", i)); err != nil {
			t.Fatal(err)
		}
	}
	allowIdentity := true
	authorizer := &fakeSemanticAuthorizer{}
	authorizer.check = func(request authz.CheckRequest) (bool, error) { return request.Action == "organization.read", nil }
	authorizer.batch = func(request authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
		decisions := make([]authz.BatchCheckDecision, len(request.Candidates))
		for i, candidate := range request.Candidates {
			decisions[i] = authz.BatchCheckDecision{Resource: candidate, Allowed: allowIdentity}
		}
		return decisions, nil
	}
	publication := &fakePublicationChecker{published: func(_, _ authz.ResourceRef) (bool, error) { return true, nil }}
	service, err := NewSemanticService(NewService(database, NewStore(), nil, audit.NewStore(), nil), capabilities.NewStore(), authorizer, publication)
	if err != nil {
		t.Fatal(err)
	}
	subject := authz.Subject{OrgID: "org:a", UserID: "user-a"}
	for _, test := range []struct {
		name         string
		limit        int
		offset       int
		wantItems    int
		wantNext     int
		wantBatch    int
		wantError    bool
		wantNarrowed bool
	}{
		{name: "zero limit rejected", limit: 0, wantError: true},
		{name: "one candidate", limit: 1, wantItems: 1, wantNext: 1, wantBatch: 1},
		{name: "fifty candidates", limit: 50, wantItems: 50, wantNext: 50, wantBatch: 50},
		{name: "fifty one offset", limit: 50, offset: 51, wantItems: 50, wantBatch: 50},
		{name: "hundred candidates", limit: 100, wantItems: 100, wantNext: 100, wantBatch: 100},
		{name: "one hundred first candidate", limit: 100, offset: 100, wantItems: 1, wantBatch: 1},
		{name: "one hundred one limit rejected", limit: 101, wantError: true},
		{name: "maximum offset empty", limit: 100, offset: 10000, wantItems: 0, wantBatch: 0},
		{name: "offset above bound rejected", limit: 100, offset: 10001, wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			authorizer.batches = nil
			page, err := service.ListVisible(ctx, subject, "org:a", types.CatalogListOptions{Limit: test.limit, Offset: test.offset})
			if test.wantError {
				if err == nil || page != nil {
					t.Fatalf("page = %+v err = %v, want bounded validation error", page, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(page.Items) != test.wantItems || len(authorizer.batches) != 0 && len(authorizer.batches[0].Candidates) != test.wantBatch || test.wantBatch == 0 && len(authorizer.batches) != 0 {
				t.Fatalf("items/batches = %d/%+v, want %d items and %d candidates", len(page.Items), authorizer.batches, test.wantItems, test.wantBatch)
			}
			if test.wantNext == 0 {
				if page.NextOffset != nil {
					t.Fatalf("nextOffset = %d, want none", *page.NextOffset)
				}
			} else if page.NextOffset == nil || *page.NextOffset != test.wantNext {
				t.Fatalf("nextOffset = %+v, want %d", page.NextOffset, test.wantNext)
			}
			if page.Narrowed != test.wantNarrowed {
				t.Fatalf("narrowed = %t, want %t", page.Narrowed, test.wantNarrowed)
			}
		})
	}

	allowIdentity = false
	page, err := service.ListVisible(ctx, subject, "org:a", types.CatalogListOptions{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 0 || page.NextOffset == nil || *page.NextOffset != 100 || !page.Narrowed {
		t.Fatalf("fully denied page = %+v, want empty narrowed page with nextOffset 100", page)
	}
	allowIdentity = true
	page, err = service.ListVisible(ctx, subject, "org:a", types.CatalogListOptions{Limit: 100, Offset: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.Items[0].ID != "global/item-100" || page.NextOffset != nil {
		t.Fatalf("page after denied first page = %+v, want the 101st candidate", page)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO catalog_items(id,source,name,snapshot_present)
		SELECT 'global/bulk-' || g,'platform','bulk-' || g,TRUE FROM generate_series(1,9901) AS g`); err != nil {
		t.Fatal(err)
	}
	page, err = service.ListVisible(ctx, subject, "org:a", types.CatalogListOptions{Limit: 1, Offset: 10000})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.NextOffset != nil {
		t.Fatalf("maximum-offset page = %+v, want one item and no out-of-range continuation", page)
	}
}
