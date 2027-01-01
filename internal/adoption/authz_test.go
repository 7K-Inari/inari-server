package adoption

import (
	"context"
	"errors"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/types"
)

type authorizationTenantResolver struct {
	org     *types.Organization
	lookups int
}

func (r *authorizationTenantResolver) GetTenant(ctx context.Context, slug string) (*types.Organization, error) {
	r.lookups++
	return r.org, nil
}

type authorizationSemantic struct{ allowed bool }

func (s authorizationSemantic) Check(ctx context.Context, request authz.CheckRequest) (bool, error) {
	return s.allowed, nil
}
func (s authorizationSemantic) BatchCheck(ctx context.Context, request authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
	return nil, nil
}

type authorizationPlatform struct {
	allowed bool
	err     error
}

func (a authorizationPlatform) Check(ctx context.Context, user, relation, object string) (bool, error) {
	if a.err != nil {
		return false, a.err
	}
	return a.allowed && relation == authz.RelationOrgCreator && object == authz.ObjectPlatform, nil
}
func (a authorizationPlatform) ListObjects(ctx context.Context, user, relation, objectType string) ([]string, error) {
	return nil, nil
}

func TestOrganizationAndPlatformAuthorizationBoundaries(t *testing.T) {
	org := &types.Organization{ID: "org:a", Slug: "a", DisplayName: "A"}
	for _, test := range []struct {
		name             string
		identity         *authn.Identity
		semanticAllowed  bool
		platformAllowed  bool
		wantAllowed      bool
		wantTenantLookup bool
	}{
		{name: "member with analytics permission", identity: &authn.Identity{Subject: "user-a", Organizations: []string{"a"}}, semanticAllowed: true, wantAllowed: true, wantTenantLookup: true},
		{name: "member denied by both PEPs", identity: &authn.Identity{Subject: "user-a", Organizations: []string{"a"}}, wantTenantLookup: true},
		{name: "nonmember Inari admin override", identity: &authn.Identity{Subject: "admin"}, platformAllowed: true, wantAllowed: true, wantTenantLookup: true},
		{name: "nonmember denied before org lookup", identity: &authn.Identity{Subject: "user-b"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			resolver := &authorizationTenantResolver{org: org}
			auth := Authorization{Tenants: resolver, Semantic: authorizationSemantic{allowed: test.semanticAllowed}, Platform: authorizationPlatform{allowed: test.platformAllowed}}
			got, _, err := auth.authorizeIdentity(context.Background(), test.identity, "a", "analytics.read")
			if test.wantAllowed && (err != nil || got == nil || got.ID != org.ID) {
				t.Fatalf("AuthorizeOrganization allowed result org=%+v err=%v", got, err)
			}
			if !test.wantAllowed && err == nil {
				t.Fatal("AuthorizeOrganization succeeded, want denial")
			}
			if (resolver.lookups > 0) != test.wantTenantLookup {
				t.Errorf("tenant lookups = %d, expected lookup=%t", resolver.lookups, test.wantTenantLookup)
			}
		})
	}
}

func TestOrgPermissionNeverGrantsPlatformScope(t *testing.T) {
	auth := Authorization{Semantic: authorizationSemantic{allowed: true}, Platform: authorizationPlatform{allowed: false}}
	if _, err := auth.authorizePlatformIdentity(context.Background(), &authn.Identity{Subject: "org-operator"}); err == nil {
		t.Fatal("platform authorization succeeded with org permission only")
	}
}

func TestOrganizationAuthorizationPropagatesPlatformBackendFailures(t *testing.T) {
	backendErr := errors.New("OpenFGA unavailable")
	org := &types.Organization{ID: "org:a", Slug: "a", DisplayName: "A"}
	for _, identity := range []*authn.Identity{
		{Subject: "nonmember"},
		{Subject: "member", Organizations: []string{"a"}},
	} {
		resolver := &authorizationTenantResolver{org: org}
		auth := Authorization{Tenants: resolver, Semantic: authorizationSemantic{allowed: false}, Platform: authorizationPlatform{err: backendErr}}
		if _, _, err := auth.authorizeIdentity(context.Background(), identity, "a", "analytics.read"); !errors.Is(err, backendErr) {
			t.Errorf("identity %s error = %v, want backend failure", identity.Subject, err)
		}
	}
}
