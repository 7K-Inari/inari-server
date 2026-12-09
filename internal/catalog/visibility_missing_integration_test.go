//go:build integration

package catalog_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/catalog"
	"github.com/7K-Inari/inari-server/internal/types"
)

func TestSetCatalogVisibilityMissingItemReturns404(t *testing.T) {
	srv, database := itServer(t)
	defer srv.Close()

	count := func(query string) int {
		t.Helper()
		var n int
		if err := database.Pool.QueryRow(context.Background(), query).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	beforeVisibility := count(`SELECT count(*) FROM catalog_visibility`)
	beforeAudit := count(`SELECT count(*) FROM audit_events`)

	for _, tc := range []struct {
		name string
		path string
		body string
	}{
		{name: "canonical with rules", path: "/api/v1/admin/catalog/missing/visibility", body: `{"rules":[{"orgId":"org:1"}]}`},
		{name: "canonical empty rules", path: "/api/v1/admin/catalog/missing/visibility", body: `{"rules":[]}`},
		{name: "source-qualified with rules", path: "/api/v1/admin/catalog/core/missing/visibility", body: `{"rules":[{"orgId":"org:1"}]}`},
		{name: "source-qualified empty rules", path: "/api/v1/admin/catalog/core/missing/visibility", body: `{"rules":[]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, body := itReq(t, srv, http.MethodPut, tc.path, "admin", tc.body)
			if status != http.StatusNotFound {
				t.Errorf("missing catalog item status = %d, want 404; body = %s", status, body)
			}
			if !strings.Contains(body, "catalog item not found") {
				t.Errorf("missing catalog item detail = %s", body)
			}
			for _, marker := range []string{"23503", "sqlstate", "pgx", "postgres", "catalog_visibility_item_id_fkey", "constraint"} {
				if strings.Contains(strings.ToLower(body), marker) {
					t.Errorf("missing catalog item response leaks %q: %s", marker, body)
				}
			}
		})
	}

	if got := count(`SELECT count(*) FROM catalog_visibility`); got != beforeVisibility {
		t.Errorf("visibility rows changed from %d to %d", beforeVisibility, got)
	}
	if got := count(`SELECT count(*) FROM audit_events`); got != beforeAudit {
		t.Errorf("audit rows changed from %d to %d", beforeAudit, got)
	}

	// Bypass the HTTP preflight to exercise the actual database FK fallback.
	err := catalog.NewStore().SetVisibility(context.Background(), database.Pool, []types.VisibilityRule{{
		ItemID: "core/definitely-missing", OrgID: "org:1",
	}})
	if !errors.Is(err, catalog.ErrItemNotFound) {
		t.Errorf("store missing-item FK error = %v, want ErrItemNotFound", err)
	}

	// Existing items preserve the current successful empty-request behavior.
	status, body := itReq(t, srv, http.MethodPut,
		"/api/v1/admin/catalog/core/postgres-aws/visibility", "admin", `{"rules":[]}`)
	if status != http.StatusOK && status != http.StatusNoContent {
		t.Errorf("valid empty visibility request status = %d, want 200/204; body = %s", status, body)
	}

	status, body = itReq(t, srv, http.MethodPut,
		"/api/v1/admin/catalog/core/postgres-aws/visibility", "admin", `{"rules":[{"orgId":"org:1"}]}`)
	if status != http.StatusOK && status != http.StatusNoContent {
		t.Errorf("valid visibility replacement status = %d, want 200/204; body = %s", status, body)
	}

	status, body = itReq(t, srv, http.MethodPut,
		"/api/v1/admin/catalog/core/postgres-aws/visibility", "admin", `{"rules":[{"orgId":""}]}`)
	if status != http.StatusUnprocessableEntity {
		t.Errorf("structural visibility validation status = %d, want 422; body = %s", status, body)
	}
}
