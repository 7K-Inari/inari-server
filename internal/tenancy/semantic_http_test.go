package tenancy

import (
	"io"
	"log/slog"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/httpserver"
)

func TestSemanticHandlerSelectsSemanticAccessWithoutMutatingLegacyService(t *testing.T) {
	legacy := NewService(&db.DB{}, nil, NewStore(), nil)
	az := &tenancySemanticRecorder{allowed: true}
	semanticService, err := NewSemanticService(legacy, az)
	if err != nil {
		t.Fatal(err)
	}
	if semanticService == legacy {
		t.Fatal("semantic service aliases the legacy service")
	}
	if legacy.pureIAMLifecycle {
		t.Fatal("legacy service acquired pure IAM lifecycle mode")
	}
	if !semanticService.pureIAMLifecycle {
		t.Fatal("semantic service did not select pure IAM lifecycle guardrails")
	}
	handler, err := NewSemanticHandler(legacy, flagAuthorizer{allow: true}, az)
	if err != nil {
		t.Fatal(err)
	}
	if handler.legacyRoles {
		t.Fatal("semantic handler registers legacy role routes")
	}
	if _, ok := handler.access.(*semanticTenancyAccess); !ok {
		t.Fatalf("semantic access type = %T", handler.access)
	}
	if handler.svc == legacy || !handler.svc.pureIAMLifecycle {
		t.Fatal("semantic handler did not retain its independent semantic service")
	}
	legacyHandler := NewHandler(legacy, flagAuthorizer{allow: true})
	if !legacyHandler.legacyRoles {
		t.Fatal("V1 handler lost legacy role routes")
	}
	if _, ok := legacyHandler.access.(*legacyTenancyAccess); !ok {
		t.Fatalf("legacy access type = %T", legacyHandler.access)
	}
}

func TestSemanticHandlerRequiresDependencies(t *testing.T) {
	svc := NewService(&db.DB{}, nil, NewStore(), nil)
	if _, err := NewSemanticService(nil, &tenancySemanticRecorder{}); err == nil {
		t.Fatal("nil service accepted")
	}
	if _, err := NewSemanticService(svc, nil); err == nil {
		t.Fatal("nil semantic authorizer accepted")
	}
	if _, err := NewSemanticHandler(svc, nil, &tenancySemanticRecorder{}); err == nil {
		t.Fatal("nil platform checker accepted")
	}
}

func TestSemanticHandlerOmitsLegacyRBACRoutes(t *testing.T) {
	legacy := NewService(&db.DB{}, nil, NewStore(), nil)
	handler, err := NewSemanticHandler(legacy, flagAuthorizer{allow: true}, &tenancySemanticRecorder{allowed: true})
	if err != nil {
		t.Fatal(err)
	}
	_, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil)
	handler.RegisterRoutes(api)
	for _, path := range []string{
		"/api/v1/tenants/{org}/rbac",
		"/api/v1/tenants/{org}/rbac/mappings",
		"/api/v1/tenants/{org}/roles",
	} {
		if api.OpenAPI().Paths[path] != nil {
			t.Errorf("legacy RBAC route %s remains in semantic surface", path)
		}
	}

	_, legacyAPI := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil)
	NewHandler(legacy, flagAuthorizer{allow: true}).RegisterRoutes(legacyAPI)
	for _, path := range []string{"/api/v1/tenants/{org}/rbac", "/api/v1/tenants/{org}/rbac/mappings"} {
		if legacyAPI.OpenAPI().Paths[path] == nil {
			t.Errorf("V1 lost legacy RBAC route %s", path)
		}
	}
}

var _ authz.SemanticAuthorizer = (*tenancySemanticRecorder)(nil)
