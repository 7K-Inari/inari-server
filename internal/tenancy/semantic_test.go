package tenancy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/types"
)

type semanticTenantResolverFunc func(ctx context.Context, slug string) (*types.Organization, error)

func (f semanticTenantResolverFunc) GetTenant(ctx context.Context, slug string) (*types.Organization, error) {
	return f(ctx, slug)
}

type tenancySemanticRecorder struct {
	allowed bool
	err     error
	checks  []authz.CheckRequest
	batches int
}

func (a *tenancySemanticRecorder) Check(_ context.Context, request authz.CheckRequest) (bool, error) {
	a.checks = append(a.checks, request)
	return a.allowed, a.err
}

func (a *tenancySemanticRecorder) BatchCheck(context.Context, authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
	a.batches++
	return nil, errors.New("unexpected BatchCheck")
}

func TestSemanticOrganizationRequest(t *testing.T) {
	request, err := semanticOrganizationRequest("org:acme", "user-1", "organization.teams.manage")
	if err != nil {
		t.Fatal(err)
	}
	want := authz.CheckRequest{OrgID: "org:acme", Subject: authz.Subject{OrgID: "org:acme", UserID: "user-1"}, Action: "organization.teams.manage", Resource: authz.ResourceRef{OrgID: "org:acme", Kind: "organization", ID: "acme"}}
	if request != want {
		t.Errorf("request = %#v, want %#v", request, want)
	}
	for _, mutate := range []func(*authz.CheckRequest){
		func(r *authz.CheckRequest) { r.OrgID = "acme" },
		func(r *authz.CheckRequest) { r.Subject.UserID = "user:user-1" },
		func(r *authz.CheckRequest) { r.Action = "clusters.kubectl" },
	} {
		candidate := request
		mutate(&candidate)
		if _, err := semanticOrganizationRequest(string(candidate.OrgID), candidate.Subject.UserID, candidate.Action); err == nil {
			t.Errorf("invalid request %#v accepted", candidate)
		}
	}
}

func TestSemanticTenancyAccessUsesCanonicalOrganizationActions(t *testing.T) {
	org := &types.Organization{ID: "org:acme", Slug: "acme"}
	resolver := semanticTenantResolverFunc(func(_ context.Context, slug string) (*types.Organization, error) {
		if slug != "acme" {
			t.Errorf("slug = %q", slug)
		}
		return org, nil
	})
	az := &tenancySemanticRecorder{allowed: true}
	access := &semanticTenancyAccess{tenants: resolver, authz: az}
	member := &authn.Identity{Subject: "user-1", Organizations: []string{"acme"}}
	router, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), stubValidator{id: member}, stubReady{})
	huma.Register(api, huma.Operation{OperationID: "semanticTenancyActions", Method: http.MethodGet, Path: "/api/v1/semantic-tenancy-actions", Security: httpserver.SecurityRequirement()},
		func(ctx context.Context, _ *struct{}) (*struct{}, error) {
			calls := []func(context.Context, string) (*types.Organization, *authn.Identity, error){access.Read, access.Admin, access.WriteSettings, access.ManageMembers, access.ManageTeams, access.ManageIdentity}
			for _, call := range calls {
				gotOrg, gotID, err := call(ctx, "acme")
				if err != nil || gotOrg != org || gotID != member {
					return nil, err
				}
			}
			return &struct{}{}, nil
		})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/semantic-tenancy-actions", nil)
	req.Header.Set("Authorization", "Bearer test")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	wantActions := []authz.Action{"organization.read", "organization.admin", "organization.settings.write", "organization.members.manage", "organization.teams.manage", "organization.identity.manage"}
	if len(az.checks) != len(wantActions) || az.batches != 0 {
		t.Fatalf("checks=%d batches=%d", len(az.checks), az.batches)
	}
	for index, action := range wantActions {
		if az.checks[index].Action != action || az.checks[index].Resource.Kind != "organization" || az.checks[index].Resource.OrgID != "org:acme" || az.checks[index].Subject.OrgID != "org:acme" {
			t.Errorf("check %d = %#v, want action %s", index, az.checks[index], action)
		}
	}
}

func TestSemanticTenancyListUsesBoundedActiveCandidatesAndTypedChecks(t *testing.T) {
	orgs := []types.Organization{{ID: "org:a", Slug: "a"}, {ID: "org:b", Slug: "b"}, {ID: "org:c", Slug: "c"}}
	var limits []int
	var after []string
	az := &tenancySemanticRecorder{allowed: true}
	access := &semanticTenancyAccess{authz: az, candidates: func(_ context.Context, userID, cursor string, limit int) (organizationCandidatePage, error) {
		if userID != "user-1" {
			t.Errorf("userID = %q", userID)
		}
		limits = append(limits, limit)
		after = append(after, cursor)
		switch cursor {
		case "":
			return organizationCandidatePage{Organizations: orgs[:2], NextAfter: "org:b"}, nil
		case "org:b":
			return organizationCandidatePage{Organizations: orgs[2:]}, nil
		default:
			t.Fatalf("unexpected cursor %q", cursor)
			return organizationCandidatePage{}, nil
		}
	}}
	id := &authn.Identity{Subject: "user-1", Organizations: []string{"a", "c"}}
	got, err := access.List(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	want := []types.Organization{orgs[0], orgs[2]}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("organizations = %#v, want %#v", got, want)
	}
	if !reflect.DeepEqual(limits, []int{100, 100}) || !reflect.DeepEqual(after, []string{"", "org:b"}) {
		t.Errorf("limits=%v cursors=%v", limits, after)
	}
	if len(az.checks) != 2 || az.batches != 0 {
		t.Fatalf("checks=%d batches=%d, want two per-org checks and no BatchCheck", len(az.checks), az.batches)
	}
	for index, orgID := range []authz.OrgID{"org:a", "org:c"} {
		if az.checks[index].OrgID != orgID || az.checks[index].Resource.OrgID != orgID || az.checks[index].Subject.OrgID != orgID || az.checks[index].Action != "organization.read" {
			t.Errorf("check %d = %#v", index, az.checks[index])
		}
	}
}

func TestSemanticTenancyListFailsWithoutPartialPage(t *testing.T) {
	backendErr := errors.New("OpenFGA unavailable")
	az := &tenancySemanticRecorder{allowed: true, err: backendErr}
	access := &semanticTenancyAccess{authz: az, candidates: func(context.Context, string, string, int) (organizationCandidatePage, error) {
		return organizationCandidatePage{Organizations: []types.Organization{{ID: "org:a", Slug: "a"}}}, nil
	}}
	got, err := access.List(context.Background(), &authn.Identity{Subject: "user-1", Organizations: []string{"a"}})
	if !errors.Is(err, backendErr) || got != nil {
		t.Fatalf("List = %#v, %v; want nil and backend error", got, err)
	}
}

func TestSemanticTenancyListRejectsUnboundedResult(t *testing.T) {
	access := &semanticTenancyAccess{authz: &tenancySemanticRecorder{allowed: true}}
	access.candidates = func(_ context.Context, _ string, after string, _ int) (organizationCandidatePage, error) {
		return organizationCandidatePage{Organizations: []types.Organization{{ID: "org:acme", Slug: "a"}}, NextAfter: after + "x"}, nil
	}
	if _, err := access.List(context.Background(), &authn.Identity{Subject: "user-1", Organizations: []string{"a"}}); err == nil {
		t.Fatal("unbounded organization candidates were accepted")
	}
}
