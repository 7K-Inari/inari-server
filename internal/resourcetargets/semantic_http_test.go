package resourcetargets

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/types"
)

type semanticTargetTenantResolverFunc func(ctx context.Context, slug string) (*types.Organization, error)

func (f semanticTargetTenantResolverFunc) GetTenant(ctx context.Context, slug string) (*types.Organization, error) {
	return f(ctx, slug)
}

func TestSemanticTargetRouteInventoryOmitsLegacyGrants(t *testing.T) {
	svc := NewService(&db.DB{}, NewStore(), nil, nil, nil, Sources{})
	tenants := semanticTargetTenantResolverFunc(func(context.Context, string) (*types.Organization, error) { return nil, nil })
	handler, err := NewSemanticHandler(svc, tenants, &targetSemanticRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	_, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil)
	handler.RegisterRoutes(api)
	actual := map[string]string{}
	for path, item := range api.OpenAPI().Paths {
		if strings.Contains(path, "/grants/") {
			t.Errorf("legacy grant route remains in semantic surface: %s", path)
		}
		for method, operation := range map[string]*huma.Operation{http.MethodGet: item.Get, http.MethodPost: item.Post, http.MethodPut: item.Put, http.MethodPatch: item.Patch, http.MethodDelete: item.Delete} {
			if operation != nil {
				actual[method+" "+path] = operation.OperationID
			}
		}
	}
	expected := map[string]string{
		"GET /api/v1/tenants/{org}/resource-target-providers": "listResourceTargetProviders",
		"GET /api/v1/tenants/{org}/resource-targets":          "listResourceTargets",
		"POST /api/v1/tenants/{org}/resource-targets":         "registerResourceTarget",
		"GET /api/v1/tenants/{org}/resource-targets/{id}":     "getResourceTarget",
		"PATCH /api/v1/tenants/{org}/resource-targets/{id}":   "updateResourceTarget",
		"DELETE /api/v1/tenants/{org}/resource-targets/{id}":  "deleteResourceTarget",
	}
	if len(actual) != len(expected) {
		t.Fatalf("semantic operations = %d, want %d: %+v", len(actual), len(expected), actual)
	}
	for route, operationID := range expected {
		if actual[route] != operationID {
			t.Errorf("%s = %q, want %q", route, actual[route], operationID)
		}
	}

	_, legacyAPI := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil)
	NewHandler(svc, tenants, nil).RegisterRoutes(legacyAPI)
	grantRoutes := 0
	for path := range legacyAPI.OpenAPI().Paths {
		if strings.Contains(path, "/grants/") {
			grantRoutes++
		}
	}
	if grantRoutes != 1 {
		t.Errorf("V1 grant path count = %d, want the shared set/revoke path", grantRoutes)
	}
}

func TestSemanticTargetErrorDoesNotMentionLegacyGrant(t *testing.T) {
	handler := &Handler{semantic: true}
	err := handler.targetError(ErrTargetDenied)
	if err == nil || !strings.Contains(err.Error(), "insufficient permissions") || strings.Contains(err.Error(), "grant required") {
		t.Errorf("semantic denial = %v", err)
	}
}

func TestNewSemanticHandlerRequiresDependencies(t *testing.T) {
	if _, err := NewSemanticHandler(nil, nil, nil); err == nil {
		t.Fatal("nil semantic handler dependencies accepted")
	}
}
