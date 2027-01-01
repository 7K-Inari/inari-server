package tenancy

import (
	"context"
	"reflect"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/types"
)

type semanticMeTenantResolverFunc func(ctx context.Context, slug string) (*types.Organization, error)

func (f semanticMeTenantResolverFunc) GetTenant(ctx context.Context, slug string) (*types.Organization, error) {
	return f(ctx, slug)
}

type semanticEffectiveFake struct {
	pages    map[string]iam.EffectivePage
	err      error
	requests []iam.EffectiveRequest
	actors   []iam.Actor
}

func (f *semanticEffectiveFake) EffectiveAccess(_ context.Context, actor iam.Actor, request iam.EffectiveRequest) (iam.EffectivePage, error) {
	f.actors = append(f.actors, actor)
	f.requests = append(f.requests, request)
	if f.err != nil {
		return iam.EffectivePage{}, f.err
	}
	return f.pages[request.After], nil
}

func allowedEffectiveEntry(action authz.Action, role string) iam.EffectiveEntry {
	return iam.EffectiveEntry{Action: action, Explanation: iam.Explanation{Allowed: true, IdentityAllows: []iam.RelationshipProvenance{{Chain: iam.StatementProvenance{Role: role}}}}}
}

func deniedEffectiveEntry(action authz.Action, role string) iam.EffectiveEntry {
	return iam.EffectiveEntry{Action: action, Explanation: iam.Explanation{Allowed: false, IdentityDenies: []iam.RelationshipProvenance{{Chain: iam.StatementProvenance{Role: role}}}}}
}

func TestSemanticEffectiveAccessUsesRoleProvenanceAndCanonicalCapabilities(t *testing.T) {
	org := &types.Organization{ID: "org:acme", Slug: "acme"}
	effective := &semanticEffectiveFake{pages: map[string]iam.EffectivePage{
		"": {Entries: []iam.EffectiveEntry{
			allowedEffectiveEntry("organization.admin", "admin"),
			allowedEffectiveEntry("resource_instances.create", "operator"),
			deniedEffectiveEntry("organization.members.manage", "denied-role"),
		}, NextCursor: "page-2"},
		"page-2": {Entries: []iam.EffectiveEntry{
			allowedEffectiveEntry("organization.members.manage", "admin"),
			allowedEffectiveEntry("organization.teams.manage", "operator"),
			allowedEffectiveEntry("iam.apply", "admin"),
			allowedEffectiveEntry("analytics.read", "operator"),
			allowedEffectiveEntry("analytics.rice.draft", "operator"),
			allowedEffectiveEntry("analytics.rice.finalize", "admin"),
		}},
	}}
	handler := &MeHandler{tenants: semanticMeTenantResolverFunc(func(context.Context, string) (*types.Organization, error) { return org, nil }), semantic: effective}
	roles, caps, err := handler.effectiveAccessSemantic(context.Background(), "user-1", "acme")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(roles, []string{"admin", "operator"}) {
		t.Errorf("roles = %v", roles)
	}
	if !caps.CanDeploy || !caps.CanManageMembers || !caps.CanManageTeams || !caps.CanManageRbac {
		t.Errorf("capabilities = %+v, want all semantic capabilities", caps)
	}
	capabilityValue := reflect.ValueOf(caps)
	for _, field := range []string{"CanViewAdoption", "CanDraftRice", "CanManageRice"} {
		value := capabilityValue.FieldByName(field)
		if !value.IsValid() || !value.Bool() {
			t.Errorf("analytics capability %s is not enabled: %+v", field, caps)
		}
	}
	if len(effective.requests) != 2 || effective.requests[0].Limit != 200 || effective.requests[0].After != "" || effective.requests[1].After != "page-2" {
		t.Errorf("requests = %+v", effective.requests)
	}
	for _, request := range effective.requests {
		if request.OrgID != org.ID || request.SubjectUserID != "" {
			t.Errorf("request leaks another subject or wrong org: %+v", request)
		}
	}
	if len(effective.actors) != 2 || effective.actors[0].UserID != "user-1" || effective.actors[1].UserID != "user-1" {
		t.Errorf("actors = %+v", effective.actors)
	}
}

func TestSemanticPermissionsSkipsDeletedAndRevokedOrganizations(t *testing.T) {
	handler := &MeHandler{semantic: &semanticEffectiveFake{}}
	handler.tenants = semanticMeTenantResolverFunc(func(_ context.Context, slug string) (*types.Organization, error) {
		if slug == "gone" {
			return nil, ErrOrgNotFound
		}
		return &types.Organization{ID: "org:" + slug, Slug: slug}, nil
	})
	effective := &semanticEffectiveFake{pages: map[string]iam.EffectivePage{
		"": {Entries: []iam.EffectiveEntry{allowedEffectiveEntry("organization.read", "viewer")}},
	}}
	handler.semantic = effective
	out := &myPermissionsOutput{}
	out.Body.Roles = map[string][]string{}
	out.Body.Tenants = map[string]TenantCapabilities{}
	if err := handler.populateSemanticPermissions(context.Background(), &authn.Identity{Subject: "user-1", Organizations: []string{"gone", "acme"}}, out); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(out.Body.Roles, map[string][]string{"acme": {"viewer"}}) {
		t.Errorf("roles = %#v", out.Body.Roles)
	}
	if _, exists := out.Body.Tenants["gone"]; exists {
		t.Error("deleted organization was returned")
	}
}

func TestSemanticEffectiveAccessRejectsRepeatedCursor(t *testing.T) {
	org := &types.Organization{ID: "org:acme", Slug: "acme"}
	effective := &semanticEffectiveFake{pages: map[string]iam.EffectivePage{
		"":     {NextCursor: "same"},
		"same": {NextCursor: "same"},
	}}
	handler := &MeHandler{tenants: semanticMeTenantResolverFunc(func(context.Context, string) (*types.Organization, error) { return org, nil }), semantic: effective}
	if _, _, err := handler.effectiveAccessSemantic(context.Background(), "user-1", "acme"); err == nil {
		t.Fatal("repeated EffectiveAccess cursor accepted")
	}
}

func TestNewSemanticMeHandlerRequiresDependencies(t *testing.T) {
	if _, err := NewSemanticMeHandler(nil, nil, nil); err == nil {
		t.Fatal("nil dependencies accepted")
	}
}
