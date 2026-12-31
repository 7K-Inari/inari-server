package restsurface_test

import (
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/restsurface"
)

func TestResourceIAMOperationsRegisteredExactlyOnce(t *testing.T) {
	_, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil)
	restsurface.Register(api, restsurface.Deps{})

	want := []string{
		"GET /api/v1/tenants/{org}/iam/policies",
		"GET /api/v1/tenants/{org}/iam/policies/{name}",
		"GET /api/v1/tenants/{org}/iam/policies/{name}/versions",
		"GET /api/v1/tenants/{org}/iam/policies/{name}/versions/{version}",
		"POST /api/v1/tenants/{org}/iam/policies/{name}/clone",
		"DELETE /api/v1/tenants/{org}/iam/policies/{name}",
		"GET /api/v1/tenants/{org}/iam/roles",
		"GET /api/v1/tenants/{org}/iam/roles/{name}",
		"GET /api/v1/tenants/{org}/iam/roles/{name}/versions",
		"GET /api/v1/tenants/{org}/iam/roles/{name}/versions/{version}",
		"POST /api/v1/tenants/{org}/iam/roles/{name}/clone",
		"DELETE /api/v1/tenants/{org}/iam/roles/{name}",
		"GET /api/v1/tenants/{org}/iam/role-bindings",
		"GET /api/v1/tenants/{org}/iam/role-bindings/{name}",
		"GET /api/v1/tenants/{org}/iam/role-bindings/{name}/versions",
		"GET /api/v1/tenants/{org}/iam/role-bindings/{name}/versions/{version}",
		"GET /api/v1/tenants/{org}/iam/resource-policies",
		"GET /api/v1/tenants/{org}/iam/resource-policies/{name}",
		"GET /api/v1/tenants/{org}/iam/resource-policies/{name}/versions",
		"GET /api/v1/tenants/{org}/iam/resource-policies/{name}/versions/{version}",
		"DELETE /api/v1/tenants/{org}/iam/resource-policies/{name}",
		"POST /api/v1/tenants/{org}/iam/simulate",
		"GET /api/v1/tenants/{org}/iam/effective",
		"GET /api/v1/tenants/{org}/iam/reconciliation",
		"POST /api/v1/tenants/{org}/iam/plan",
		"POST /api/v1/tenants/{org}/iam/apply",
	}
	sort.Strings(want)
	var got []string
	for path, item := range api.OpenAPI().Paths {
		if !strings.HasPrefix(path, "/api/v1/tenants/{org}/iam/") {
			continue
		}
		for method, registered := range map[string]bool{
			http.MethodGet: item.Get != nil, http.MethodPut: item.Put != nil, http.MethodPost: item.Post != nil,
			http.MethodDelete: item.Delete != nil, http.MethodPatch: item.Patch != nil, http.MethodHead: item.Head != nil,
			http.MethodOptions: item.Options != nil, http.MethodTrace: item.Trace != nil,
		} {
			if registered {
				got = append(got, method+" "+path)
			}
		}
	}
	sort.Strings(got)
	if len(got) != 26 {
		t.Fatalf("IAM operation count = %d, want 26; operations = %v", len(got), got)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Errorf("IAM operation %d = %q, want %q", index, got[index], want[index])
		}
	}
}

func TestLegacyRoleGrantAndVisibilityRoutesAreNotRegistered(t *testing.T) {
	_, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil)
	restsurface.Register(api, restsurface.Deps{})
	for _, path := range []string{
		"/api/v1/tenants/{org}/roles",
		"/api/v1/tenants/{org}/roles/{role}",
		"/api/v1/tenants/{org}/permissions/catalog",
		"/api/v1/tenants/{org}/rbac",
		"/api/v1/tenants/{org}/rbac/mappings",
		"/api/v1/tenants/{org}/resource-targets/{id}/grants/{teamId}",
		"/api/v1/tenants/{org}/catalog-visibility",
		"/api/v1/tenants/{org}/catalog-visibility/{item}",
		"/api/v1/tenants/{org}/catalog-visibility/{source}/{name}",
		"/api/v1/admin/catalog/{item}/visibility",
		"/api/v1/admin/catalog/{source}/{name}/visibility",
	} {
		if api.OpenAPI().Paths[path] != nil {
			t.Errorf("legacy route remains registered: %s", path)
		}
	}
}

func TestNativeClusterAccessRoutesRemainIndependent(t *testing.T) {
	_, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil)
	restsurface.Register(api, restsurface.Deps{})
	for _, operation := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/tenants/{org}/clusters/{id}/access-grants"},
		{http.MethodPatch, "/api/v1/tenants/{org}/clusters/{id}/access-grants/{grantId}"},
		{http.MethodPost, "/api/v1/tenants/{org}/clusters/{id}/access-grants/{grantId}/confirm"},
		{http.MethodDelete, "/api/v1/tenants/{org}/clusters/{id}/access-grants/{grantId}"},
	} {
		item := api.OpenAPI().Paths[operation.path]
		if item == nil {
			t.Errorf("native ClusterAccessGrant path is missing: %s", operation.path)
			continue
		}
		var found bool
		switch operation.method {
		case http.MethodGet:
			found = item.Get != nil
		case http.MethodPatch:
			found = item.Patch != nil
		case http.MethodPost:
			found = item.Post != nil
		case http.MethodDelete:
			found = item.Delete != nil
		}
		if !found {
			t.Errorf("%s %s is not registered", operation.method, operation.path)
		}
	}
}
