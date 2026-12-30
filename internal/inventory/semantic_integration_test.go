//go:build integration

package inventory

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
)

type recordingInventoryAuthorizer struct {
	allowedID string
	checks    []authz.CheckRequest
	batches   []authz.BatchCheckRequest
}

func (a *recordingInventoryAuthorizer) Check(_ context.Context, request authz.CheckRequest) (bool, error) {
	a.checks = append(a.checks, request)
	return request.Resource.ID == a.allowedID, nil
}

func (a *recordingInventoryAuthorizer) BatchCheck(_ context.Context, request authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
	a.batches = append(a.batches, request)
	decisions := make([]authz.BatchCheckDecision, len(request.Candidates))
	for i, candidate := range request.Candidates {
		decisions[i] = authz.BatchCheckDecision{Resource: candidate, Allowed: candidate.ID == a.allowedID}
	}
	return decisions, nil
}

func TestSemanticInventoryExactChecksAndCandidateCursor(t *testing.T) {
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
		('org:acme','acme','Acme','kc-acme'),('org:other','other','Other','kc-other');
		INSERT INTO clusters(id,org_id,name,state) VALUES('cluster-a','org:acme','a','active'),('cluster-b','org:other','b','active');
		INSERT INTO resource_instances(id,org_id,cluster_id,catalog_item_id,version,spec,created_at) VALUES
		('instance-a','org:acme','cluster-a','core/widget','v1','{}','2024-01-02T00:00:00Z'),
		('instance-b','org:acme','cluster-a','core/widget','v1','{}','2024-01-01T00:00:00Z'),
		('instance-c','org:other','cluster-b','core/widget','v1','{}','2024-01-03T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	authorizer := &recordingInventoryAuthorizer{allowedID: "instance-b"}
	semantic, err := NewSemanticService(NewService(database, NewStore(), nil, nil), authorizer)
	if err != nil {
		t.Fatal(err)
	}
	subject := authz.Subject{OrgID: "org:acme", UserID: "user-1"}
	if _, err := semantic.Get(ctx, subject, "org:acme", "instance-a"); !errors.Is(err, ErrInstanceNotFound) {
		t.Fatalf("denied get error = %v, want not found", err)
	}
	got, err := semantic.Get(ctx, subject, "org:acme", "instance-b")
	if err != nil || got.ID != "instance-b" {
		t.Fatalf("allowed get = %+v, %v", got, err)
	}
	if len(authorizer.checks) != 2 {
		t.Fatalf("exact checks = %d, want 2", len(authorizer.checks))
	}
	for _, request := range authorizer.checks {
		if request.OrgID != "org:acme" || request.Subject != subject || request.Action != "resource_instances.read" || request.Resource.Kind != "resource_instance" || request.Resource.OrgID != "org:acme" {
			t.Fatalf("invalid exact request: %+v", request)
		}
	}
	first, err := semantic.List(ctx, subject, "org:acme", SemanticListOptions{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Instances) != 0 || first.NextCursor == "" {
		t.Fatalf("fully denied first page = %+v, want empty with continuation", first)
	}
	second, err := semantic.List(ctx, subject, "org:acme", SemanticListOptions{Limit: 1, Cursor: first.NextCursor})
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Instances) != 1 || second.Instances[0].ID != "instance-b" || second.NextCursor != "" {
		t.Fatalf("second page = %+v, want instance-b without continuation", second)
	}
	if len(authorizer.batches) != 2 {
		t.Fatalf("BatchCheck pages = %d, want 2", len(authorizer.batches))
	}
	for _, batch := range authorizer.batches {
		if batch.Action != "resource_instances.read" || batch.ResourceKind != "resource_instance" || len(batch.Candidates) != 1 || batch.Subject != subject {
			t.Fatalf("invalid candidate batch: %+v", batch)
		}
	}
	if _, err := semantic.Get(ctx, subject, "org:acme", "instance-c"); !errors.Is(err, ErrInstanceNotFound) {
		t.Fatalf("cross-org get error = %v, want not found", err)
	}
}

type allowAllInventoryAuthorizer struct{ batches []int }

func (a *allowAllInventoryAuthorizer) Check(context.Context, authz.CheckRequest) (bool, error) {
	return true, nil
}
func (a *allowAllInventoryAuthorizer) BatchCheck(_ context.Context, request authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
	a.batches = append(a.batches, len(request.Candidates))
	out := make([]authz.BatchCheckDecision, len(request.Candidates))
	for i, candidate := range request.Candidates {
		out[i] = authz.BatchCheckDecision{Resource: candidate, Allowed: true}
	}
	return out, nil
}

func TestSemanticInventoryCandidateBoundaries(t *testing.T) {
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
		('org:acme','acme','Acme','kc-acme'),('org:empty','empty','Empty','kc-empty');
		INSERT INTO clusters(id,org_id,name,state) VALUES('cluster-a','org:acme','a','active')`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 101; i++ {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO resource_instances(id,org_id,cluster_id,catalog_item_id,version,spec,created_at)
			VALUES($1,'org:acme','cluster-a','core/widget','v1','{}','2024-01-01T00:00:00Z')`, fmt.Sprintf("instance-%03d", i)); err != nil {
			t.Fatal(err)
		}
	}
	authorizer := &allowAllInventoryAuthorizer{}
	semantic, err := NewSemanticService(NewService(database, NewStore(), nil, nil), authorizer)
	if err != nil {
		t.Fatal(err)
	}
	subject := authz.Subject{OrgID: "org:acme", UserID: "user-1"}
	empty, err := semantic.List(ctx, authz.Subject{OrgID: "org:empty", UserID: "user-1"}, "org:empty", SemanticListOptions{Limit: 100})
	if err != nil || len(empty.Instances) != 0 || empty.NextCursor != "" {
		t.Fatalf("zero-candidate page = %+v, %v", empty, err)
	}
	one, err := semantic.List(ctx, subject, "org:acme", SemanticListOptions{Limit: 1})
	if err != nil || len(one.Instances) != 1 || one.NextCursor == "" {
		t.Fatalf("one-candidate page = %+v, %v", one, err)
	}
	for _, test := range []struct {
		limit      int
		wantPages  []int
		wantCounts []int
	}{
		{limit: 50, wantPages: []int{50, 50, 1}, wantCounts: []int{50, 50, 1}},
		{limit: 100, wantPages: []int{100, 1}, wantCounts: []int{100, 1}},
	} {
		t.Run(fmt.Sprintf("limit-%d", test.limit), func(t *testing.T) {
			before := len(authorizer.batches)
			cursor := ""
			seen := map[string]bool{}
			for pageIndex, want := range test.wantPages {
				page, err := semantic.List(ctx, subject, "org:acme", SemanticListOptions{Limit: test.limit, Cursor: cursor})
				if err != nil {
					t.Fatal(err)
				}
				if len(page.Instances) != want {
					t.Fatalf("page %d length = %d, want %d", pageIndex, len(page.Instances), want)
				}
				for _, instance := range page.Instances {
					if seen[instance.ID] {
						t.Fatalf("duplicate instance %s across cursor pages", instance.ID)
					}
					seen[instance.ID] = true
				}
				cursor = page.NextCursor
				if pageIndex < len(test.wantPages)-1 && cursor == "" {
					t.Fatalf("page %d has no required continuation", pageIndex)
				}
			}
			if cursor != "" || len(seen) != 101 {
				t.Fatalf("final cursor = %q, unique instances = %d; want empty and 101", cursor, len(seen))
			}
			var counts []int
			for _, count := range authorizer.batches[before:] {
				counts = append(counts, count)
			}
			if fmt.Sprint(counts) != fmt.Sprint(test.wantCounts) {
				t.Fatalf("BatchCheck candidate counts = %v, want %v", counts, test.wantCounts)
			}
		})
	}
}
