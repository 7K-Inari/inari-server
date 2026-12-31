package catalog

import (
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/danielgtaylor/huma/v2"
)

func TestSemanticCatalogRouteInventoryExcludesLegacyVisibility(t *testing.T) {
	_, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil)
	NewSemanticHandler(nil, nil).RegisterRoutes(api)
	actual := map[string]string{}
	for path, item := range api.OpenAPI().Paths {
		if strings.Contains(path, "visibility") {
			t.Fatalf("legacy visibility route remains in semantic surface: %s", path)
		}
		for method, operation := range map[string]*huma.Operation{
			http.MethodGet: item.Get, http.MethodPost: item.Post, http.MethodPut: item.Put, http.MethodDelete: item.Delete,
		} {
			if operation != nil {
				actual[method+" "+path] = operation.OperationID
			}
		}
	}
	expected := map[string]string{
		"GET /api/v1/tenants/{org}/catalog":                        "listCatalog",
		"GET /api/v1/tenants/{org}/catalog/{item}":                 "getCatalogItem",
		"PUT /api/v1/tenants/{org}/catalog/{item}/pin":             "pinCatalogVersion",
		"DELETE /api/v1/tenants/{org}/catalog/{item}/pin":          "unpinCatalogVersion",
		"POST /api/v1/admin/catalog/sync":                          "syncCatalog",
		"GET /api/v1/admin/catalog/sources":                        "listCatalogSources",
		"GET /api/v1/admin/templates/sources":                      "listTemplateSources",
		"POST /api/v1/admin/templates/sync":                        "syncTemplates",
		"GET /api/v1/tenants/{org}/catalog/{source}/{name}":        "getSourceCatalogItem",
		"PUT /api/v1/tenants/{org}/catalog/{source}/{name}/pin":    "pinSourceCatalogVersion",
		"DELETE /api/v1/tenants/{org}/catalog/{source}/{name}/pin": "unpinSourceCatalogVersion",
	}
	if len(actual) != len(expected) {
		t.Fatalf("semantic catalog operations = %d, want %d: %+v", len(actual), len(expected), actual)
	}
	for route, operationID := range expected {
		if actual[route] != operationID {
			t.Errorf("%s = %q, want %q", route, actual[route], operationID)
		}
	}
}
