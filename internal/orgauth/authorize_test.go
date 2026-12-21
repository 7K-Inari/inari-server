package orgauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/types"
)

type testValidator struct{ id *authn.Identity }

func (v testValidator) Validate(context.Context, string) (*authn.Identity, error) {
	return v.id, nil
}

type testReady struct{}

func (testReady) Ping(context.Context) error { return nil }

type testTenants struct {
	org   *types.Organization
	err   error
	calls *[]string
}

func (r *testTenants) GetTenant(_ context.Context, slug string) (*types.Organization, error) {
	*r.calls = append(*r.calls, "tenant:"+slug)
	return r.org, r.err
}

type checkCall struct {
	user, relation, object string
}

type testAuthorizer struct {
	allowed bool
	err     error
	calls   *[]string
	checks  []checkCall
}

func (a *testAuthorizer) Check(_ context.Context, user, relation, object string) (bool, error) {
	*a.calls = append(*a.calls, "check")
	a.checks = append(a.checks, checkCall{user: user, relation: relation, object: object})
	return a.allowed, a.err
}

func (a *testAuthorizer) ListObjects(context.Context, string, string, string) ([]string, error) {
	return nil, nil
}

func TestAuthorize(t *testing.T) {
	resolverErr := errors.New("tenant store unavailable")
	checkErr := errors.New("authorization backend unavailable")
	member := &authn.Identity{Subject: "user-1", Organizations: []string{"acme"}}
	org := &types.Organization{ID: "org:1", Slug: "acme"}

	tests := []struct {
		name       string
		identity   *authn.Identity
		tenantOrg  *types.Organization
		tenantErr  error
		allowed    bool
		checkErr   error
		wantStatus int
		wantDetail string
		wantErr    error
		wantCalls  []string
		wantResult bool
	}{
		{
			name:       "unauthenticated",
			wantStatus: http.StatusUnauthorized,
			wantDetail: "unauthenticated",
		},
		{
			name:       "not an organization member",
			identity:   &authn.Identity{Subject: "user-1", Organizations: []string{"other"}},
			wantStatus: http.StatusForbidden,
			wantDetail: "not a member of this organization",
		},
		{
			name:       "organization not found",
			identity:   member,
			tenantErr:  tenancy.ErrOrgNotFound,
			wantStatus: http.StatusNotFound,
			wantDetail: "organization not found",
			wantCalls:  []string{"tenant:acme"},
		},
		{
			name:       "wrapped organization not found",
			identity:   member,
			tenantErr:  fmt.Errorf("lookup tenant: %w", tenancy.ErrOrgNotFound),
			wantStatus: http.StatusNotFound,
			wantDetail: "organization not found",
			wantCalls:  []string{"tenant:acme"},
		},
		{
			name:       "tenant resolver error is preserved",
			identity:   member,
			tenantErr:  resolverErr,
			wantStatus: http.StatusInternalServerError,
			wantErr:    resolverErr,
			wantCalls:  []string{"tenant:acme"},
		},
		{
			name:       "authorization error is preserved",
			identity:   member,
			tenantOrg:  org,
			checkErr:   checkErr,
			wantStatus: http.StatusInternalServerError,
			wantErr:    checkErr,
			wantCalls:  []string{"tenant:acme", "check"},
		},
		{
			name:       "insufficient permissions",
			identity:   member,
			tenantOrg:  org,
			wantStatus: http.StatusForbidden,
			wantDetail: "insufficient permissions",
			wantCalls:  []string{"tenant:acme", "check"},
		},
		{
			name:       "authorized",
			identity:   member,
			tenantOrg:  org,
			allowed:    true,
			wantStatus: http.StatusNoContent,
			wantCalls:  []string{"tenant:acme", "check"},
			wantResult: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			calls := []string{}
			tenants := &testTenants{org: tc.tenantOrg, err: tc.tenantErr, calls: &calls}
			az := &testAuthorizer{allowed: tc.allowed, err: tc.checkErr, calls: &calls}
			router, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), testValidator{id: tc.identity}, testReady{})

			var gotOrg *types.Organization
			var gotIdentity *authn.Identity
			var gotErr error
			huma.Register(api, huma.Operation{
				OperationID: "testAuthorize",
				Method:      http.MethodGet,
				Path:        "/api/v1/test-authorize",
				Security:    httpserver.SecurityRequirement(),
			}, func(ctx context.Context, _ *struct{}) (*struct{}, error) {
				gotOrg, gotIdentity, gotErr = Authorize(ctx, tenants, az, "acme", authz.RelationTenantRead)
				if gotErr != nil {
					return nil, gotErr
				}
				return &struct{}{}, nil
			})

			req := httptest.NewRequest(http.MethodGet, "/api/v1/test-authorize", nil)
			req.Header.Set("Authorization", "Bearer test")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body = %s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantDetail != "" {
				var body struct {
					Detail string `json:"detail"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					t.Fatalf("decode error response: %v; body = %s", err, rec.Body.String())
				}
				if body.Detail != tc.wantDetail {
					t.Errorf("detail = %q, want %q", body.Detail, tc.wantDetail)
				}
			}
			if tc.wantResult && gotErr != nil {
				t.Fatalf("Authorize error = %v, want nil", gotErr)
			}
			if !tc.wantResult && gotErr == nil {
				t.Fatal("Authorize error = nil, want error")
			}
			if tc.wantErr != nil && !errors.Is(gotErr, tc.wantErr) {
				t.Errorf("Authorize error = %v, want errors.Is(_, %v)", gotErr, tc.wantErr)
			}
			if !slices.Equal(calls, tc.wantCalls) {
				t.Errorf("calls = %v, want %v", calls, tc.wantCalls)
			}
			if tc.wantResult {
				if gotOrg != org || gotIdentity != member {
					t.Errorf("Authorize returned org=%p identity=%p, want org=%p identity=%p", gotOrg, gotIdentity, org, member)
				}
			} else if gotOrg != nil || gotIdentity != nil {
				t.Errorf("Authorize returned org=%v identity=%v on failure", gotOrg, gotIdentity)
			}
			if slices.Contains(tc.wantCalls, "check") {
				want := checkCall{
					user:     authz.UserObject(member.Subject),
					relation: authz.RelationTenantRead,
					object:   authz.OrgObject(org.ID),
				}
				if len(az.checks) != 1 || az.checks[0] != want {
					t.Errorf("Check calls = %+v, want exactly %+v", az.checks, want)
				}
			} else if len(az.checks) != 0 {
				t.Errorf("Check calls = %+v, want none", az.checks)
			}
		})
	}
}
