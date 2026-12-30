package scaffold

import (
	"io"
	"log/slog"
	"net/http"
	"testing"

	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/danielgtaylor/huma/v2"
)

func TestSemanticScaffoldRouteInventory(t *testing.T) {
	_, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil)
	NewSemanticHandler(nil, nil).RegisterRoutes(api)
	actual := map[string]string{}
	for path, item := range api.OpenAPI().Paths {
		for method, operation := range map[string]*huma.Operation{
			http.MethodGet: item.Get, http.MethodPost: item.Post,
		} {
			if operation != nil {
				actual[method+" "+path] = operation.OperationID
			}
		}
	}
	expected := map[string]string{
		"GET /api/v1/tenants/{org}/templates":                       "listTemplates",
		"GET /api/v1/tenants/{org}/templates/{name}":                "getTemplate",
		"POST /api/v1/tenants/{org}/templates/{name}/runs":          "createScaffoldRun",
		"GET /api/v1/tenants/{org}/templates/{source}/{name}":       "getSourceTemplate",
		"POST /api/v1/tenants/{org}/templates/{source}/{name}/runs": "createSourceScaffoldRun",
		"GET /api/v1/tenants/{org}/scaffold-runs/{runId}":           "getScaffoldRun",
		"POST /api/v1/tenants/{org}/scaffold-runs/{runId}/cancel":   "cancelScaffoldRun",
		"POST /api/v1/tenants/{org}/scaffold-runs/{runId}/retry":    "retryScaffoldRun",
	}
	if len(actual) != len(expected) {
		t.Fatalf("semantic scaffold operations = %d, want %d: %+v", len(actual), len(expected), actual)
	}
	for route, operationID := range expected {
		if actual[route] != operationID {
			t.Errorf("%s = %q, want %q", route, actual[route], operationID)
		}
	}
}
