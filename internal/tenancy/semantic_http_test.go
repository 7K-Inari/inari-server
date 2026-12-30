package tenancy

import (
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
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

var _ authz.SemanticAuthorizer = (*tenancySemanticRecorder)(nil)
