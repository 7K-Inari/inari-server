package orgauth

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/types"
)

type recordingSemanticAuthorizer struct {
	allowed bool
	err     error
	checks  []authz.CheckRequest
	batches int
}

func (a *recordingSemanticAuthorizer) Check(_ context.Context, request authz.CheckRequest) (bool, error) {
	a.checks = append(a.checks, request)
	return a.allowed, a.err
}

func (a *recordingSemanticAuthorizer) BatchCheck(context.Context, authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
	a.batches++
	return nil, errors.New("unexpected BatchCheck")
}

func TestOrganizationCheckRequest(t *testing.T) {
	request, err := OrganizationCheckRequest("org:acme", "user-1", "organization.members.manage")
	if err != nil {
		t.Fatalf("OrganizationCheckRequest: %v", err)
	}
	want := authz.CheckRequest{
		OrgID:    "org:acme",
		Subject:  authz.Subject{OrgID: "org:acme", UserID: "user-1"},
		Action:   "organization.members.manage",
		Resource: authz.ResourceRef{OrgID: "org:acme", Kind: "organization", ID: "acme"},
	}
	if request != want {
		t.Errorf("request = %#v, want %#v", request, want)
	}
	for _, tc := range []struct {
		name    string
		orgID   string
		subject string
		action  authz.Action
	}{
		{name: "missing org prefix", orgID: "acme", subject: "user-1", action: "organization.read"},
		{name: "empty org", subject: "user-1", action: "organization.read"},
		{name: "cross-org-like org", orgID: "org:acme:other", subject: "user-1", action: "organization.read"},
		{name: "raw subject object", orgID: "org:acme", subject: "user:user-1", action: "organization.read"},
		{name: "empty subject", orgID: "org:acme", action: "organization.read"},
		{name: "wrong resource action", orgID: "org:acme", subject: "user-1", action: "clusters.kubectl"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := OrganizationCheckRequest(tc.orgID, tc.subject, tc.action); err == nil {
				t.Fatal("OrganizationCheckRequest error = nil, want validation error")
			}
		})
	}
}

func TestNewSemanticResolverRequiresDependencies(t *testing.T) {
	az := &recordingSemanticAuthorizer{}
	if _, err := NewSemanticResolver(nil, az); err == nil {
		t.Fatal("nil tenant resolver accepted")
	}
	calls := []string{}
	if _, err := NewSemanticResolver(&testTenants{calls: &calls}, nil); err == nil {
		t.Fatal("nil semantic authorizer accepted")
	}
}

func TestSemanticResolverAuthorize(t *testing.T) {
	resolverErr := errors.New("tenant store unavailable")
	checkErr := errors.New("authorization backend unavailable")
	member := &authn.Identity{Subject: "user-1", Organizations: []string{"acme"}}
	org := &types.Organization{ID: "org:acme-id", Slug: "acme"}
	tests := []struct {
		name       string
		identity   *authn.Identity
		tenantOrg  *types.Organization
		tenantErr  error
		allowed    bool
		checkErr   error
		wantStatus int
		wantErr    error
		wantCalls  int
	}{
		{name: "unauthenticated", wantStatus: http.StatusUnauthorized},
		{name: "not a member", identity: &authn.Identity{Subject: "user-1", Organizations: []string{"other"}}, wantStatus: http.StatusForbidden},
		{name: "org not found", identity: member, tenantErr: tenancy.ErrOrgNotFound, wantStatus: http.StatusNotFound},
		{name: "resolver failure", identity: member, tenantErr: resolverErr, wantStatus: http.StatusInternalServerError, wantErr: resolverErr},
		{name: "backend failure", identity: member, tenantOrg: org, checkErr: checkErr, wantStatus: http.StatusInternalServerError, wantErr: checkErr, wantCalls: 1},
		{name: "denied", identity: member, tenantOrg: org, wantStatus: http.StatusForbidden, wantCalls: 1},
		{name: "allowed", identity: member, tenantOrg: org, allowed: true, wantStatus: http.StatusNoContent, wantCalls: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			calls := []string{}
			tenants := &testTenants{org: tc.tenantOrg, err: tc.tenantErr, calls: &calls}
			az := &recordingSemanticAuthorizer{allowed: tc.allowed, err: tc.checkErr}
			resolver, err := NewSemanticResolver(tenants, az)
			if err != nil {
				t.Fatal(err)
			}
			router, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), testValidator{id: tc.identity}, testReady{})
			var gotOrg *types.Organization
			var gotIdentity *authn.Identity
			var gotErr error
			huma.Register(api, huma.Operation{OperationID: "testSemanticAuthorize", Method: http.MethodGet, Path: "/api/v1/test-semantic-authorize", Security: httpserver.SecurityRequirement()},
				func(ctx context.Context, _ *struct{}) (*struct{}, error) {
					gotOrg, gotIdentity, gotErr = resolver.Authorize(ctx, "acme", "organization.members.manage")
					return &struct{}{}, gotErr
				})
			req := httptest.NewRequest(http.MethodGet, "/api/v1/test-semantic-authorize", nil)
			req.Header.Set("Authorization", "Bearer test")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantErr != nil && !errors.Is(gotErr, tc.wantErr) {
				t.Errorf("error = %v, want errors.Is(_, %v)", gotErr, tc.wantErr)
			}
			if len(az.checks) != tc.wantCalls || az.batches != 0 {
				t.Errorf("checks = %d batches = %d, want %d and zero", len(az.checks), az.batches, tc.wantCalls)
			}
			if tc.wantStatus == http.StatusNoContent {
				if gotOrg != org || gotIdentity != member || gotErr != nil {
					t.Errorf("result org=%p identity=%p err=%v", gotOrg, gotIdentity, gotErr)
				}
				want := authz.CheckRequest{OrgID: "org:acme-id", Subject: authz.Subject{OrgID: "org:acme-id", UserID: "user-1"}, Action: "organization.members.manage", Resource: authz.ResourceRef{OrgID: "org:acme-id", Kind: "organization", ID: "acme-id"}}
				if len(az.checks) != 1 || az.checks[0] != want {
					t.Errorf("CheckRequest = %#v, want %#v", az.checks, []authz.CheckRequest{want})
				}
			} else if gotOrg != nil || gotIdentity != nil {
				t.Errorf("failure returned org=%v identity=%v", gotOrg, gotIdentity)
			}
		})
	}
}

func TestAuthorizeSemanticRejectsMalformedResolvedOrganization(t *testing.T) {
	calls := []string{}
	tenants := &testTenants{org: &types.Organization{ID: "acme", Slug: "acme"}, calls: &calls}
	az := &recordingSemanticAuthorizer{allowed: true}
	member := &authn.Identity{Subject: "user-1", Organizations: []string{"acme"}}
	router, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), testValidator{id: member}, testReady{})
	var gotErr error
	huma.Register(api, huma.Operation{OperationID: "testMalformedSemanticOrg", Method: http.MethodGet, Path: "/api/v1/test-malformed-semantic-org", Security: httpserver.SecurityRequirement()},
		func(ctx context.Context, _ *struct{}) (*struct{}, error) {
			_, _, gotErr = AuthorizeSemantic(ctx, tenants, az, "acme", "organization.read")
			return &struct{}{}, gotErr
		})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/test-malformed-semantic-org", nil)
	req.Header.Set("Authorization", "Bearer test")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError || gotErr == nil {
		t.Fatalf("status=%d error=%v, want malformed organization failure", rec.Code, gotErr)
	}
	if len(az.checks) != 0 || az.batches != 0 {
		t.Errorf("semantic backend called for malformed org: checks=%d batches=%d", len(az.checks), az.batches)
	}
}
