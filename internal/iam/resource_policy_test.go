package iam

import (
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func TestResourcePolicyOrganizationAndPlatformPublication(t *testing.T) {
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.CompileResolved(publicationCompilerFixture(t,
		storedPublicationPolicy("org-allow", OwnershipOrganization, publicationStatement("Allow", EffectAllow, NewWholeTypeIRN("org:acme", "catalog_item"))),
		storedPublicationPolicy("platform-allow", OwnershipPlatform, publicationStatement("Allow", EffectAllow, NewWholeTypeIRN("org:acme", "catalog_item"))),
	))
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled.Publications) != 2 {
		t.Fatalf("publication decisions = %+v, want organization-wide decisions for two resources", compiled.Publications)
	}
	for _, decision := range compiled.Publications {
		if !decision.Published || decision.Parent.Kind != "organization" || decision.Edge == nil {
			t.Errorf("decision = %+v, want published organization path", decision)
		}
		if len(decision.Organization.Allows) != 1 {
			t.Errorf("organization layer = %+v", decision.Organization)
		}
		if decision.Ownership == OwnershipPlatform && len(decision.Platform.Allows) != 1 {
			t.Errorf("platform-global decision lacks platform allow: %+v", decision)
		}
	}
	if len(compiled.Relationships) != 2 {
		t.Fatalf("relationships = %+v, want two publication edges", compiled.Relationships)
	}
}

func TestResourcePolicyMissingAllowsAndExplicitDenyPrecedence(t *testing.T) {
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	orgAllow := storedPublicationPolicy("org-allow", OwnershipOrganization, publicationStatement("Allow", EffectAllow, NewWholeTypeIRN("org:acme", "catalog_item")))
	platformAllow := storedPublicationPolicy("platform-allow", OwnershipPlatform, publicationStatement("Allow", EffectAllow, NewWholeTypeIRN("org:acme", "catalog_item")))
	globalIRN := catalogItemIRN(t, "org:acme", "core/payments")
	orgIRN := catalogItemIRN(t, "org:acme", "component/acme--payments")
	tests := []struct {
		name                string
		policies            []StoredResourcePolicy
		wantGlobalPublished bool
		wantOrgPublished    bool
	}{
		{name: "missing platform allow", policies: []StoredResourcePolicy{orgAllow}, wantOrgPublished: true},
		{name: "missing organization allow", policies: []StoredResourcePolicy{platformAllow}},
		{name: "platform deny wins", policies: []StoredResourcePolicy{orgAllow, platformAllow, storedPublicationPolicy("platform-deny", OwnershipPlatform, publicationStatement("Deny", EffectDeny, globalIRN))}, wantOrgPublished: true},
		{name: "organization deny wins", policies: []StoredResourcePolicy{orgAllow, platformAllow, storedPublicationPolicy("org-deny", OwnershipOrganization, publicationStatement("Deny", EffectDeny, globalIRN))}, wantOrgPublished: true},
		{name: "organization owned deny", policies: []StoredResourcePolicy{orgAllow, platformAllow, storedPublicationPolicy("org-owned-deny", OwnershipOrganization, publicationStatement("Deny", EffectDeny, orgIRN))}, wantGlobalPublished: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			compiled, err := compiler.CompileResolved(publicationCompilerFixture(t, test.policies...))
			if err != nil {
				t.Fatal(err)
			}
			gotGlobal := publicationForResource(compiled, "core/payments")
			gotOrg := publicationForResource(compiled, "component/acme--payments")
			if gotGlobal.Published != test.wantGlobalPublished || gotOrg.Published != test.wantOrgPublished {
				t.Fatalf("global published = %t (want %t), org published = %t (want %t): %+v", gotGlobal.Published, test.wantGlobalPublished, gotOrg.Published, test.wantOrgPublished, compiled.Publications)
			}
		})
	}
}

func TestResourcePolicyMultipleClusterPathsRetractIndependently(t *testing.T) {
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	orgWide := publicationStatement("OrgWide", EffectAllow, NewWholeTypeIRN("org:acme", "catalog_item"))
	clusterA := publicationStatement("ClusterA", EffectAllow, NewWholeTypeIRN("org:acme", "catalog_item"), "cluster-a")
	clusterB := publicationStatement("ClusterB", EffectAllow, NewWholeTypeIRN("org:acme", "catalog_item"), "cluster-b")
	policies := []StoredResourcePolicy{
		storedPublicationPolicy("org-wide", OwnershipOrganization, orgWide),
		storedPublicationPolicy("platform-wide", OwnershipPlatform, orgWide),
		storedPublicationPolicy("org-a", OwnershipOrganization, clusterA),
		storedPublicationPolicy("platform-a", OwnershipPlatform, clusterA),
		storedPublicationPolicy("platform-b", OwnershipPlatform, clusterB),
	}
	compiled, err := compiler.CompileResolved(publicationCompilerFixture(t, policies...))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		resourceID string
		clusterID  string
		published  bool
	}{
		{"core/payments", "acme", true},
		{"core/payments", "cluster-a", true},
		{"core/payments", "cluster-b", false},
		{"component/acme--payments", "acme", true},
		{"component/acme--payments", "cluster-a", true},
	} {
		decision := publicationForPath(compiled, test.resourceID, test.clusterID)
		if decision.Published != test.published {
			t.Errorf("resource %s parent %s published = %t, want %t: %+v", test.resourceID, test.clusterID, decision.Published, test.published, decision)
		}
	}

	withoutPlatformA := append([]StoredResourcePolicy(nil), policies...)
	withoutPlatformA = append(withoutPlatformA[:3], withoutPlatformA[4:]...)
	next, err := compiler.CompileResolved(publicationCompilerFixture(t, withoutPlatformA...))
	if err != nil {
		t.Fatal(err)
	}
	changes, err := next.Diff(compiled)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes.Retract) != 1 || changes.Retract[0].Object != "catalog_item:core/payments" || changes.Retract[0].User != "cluster:cluster-a" || len(changes.Grant) != 0 {
		t.Fatalf("cluster path retraction = %+v, want only global cluster-a edge", changes)
	}
	if !publicationForPath(next, "component/acme--payments", "cluster-a").Published {
		t.Fatal("organization-owned cluster path was retracted with platform path")
	}
}

func publicationStatement(sid string, effect Effect, resource string, clusters ...string) ResourcePolicyStatement {
	return ResourcePolicyStatement{Sid: sid, Effect: effect, Action: "catalog.items.publish", Resources: []string{resource}, ClusterIDs: clusters}
}

func storedPublicationPolicy(name string, ownership ResourceOwnership, statements ...ResourcePolicyStatement) StoredResourcePolicy {
	return StoredResourcePolicy{Policy: ResourcePolicy{DocumentMeta: DocumentMeta{OrgID: "org:acme", Name: name}, Statements: statements}, Ownership: ownership, ActiveVersion: 1, ContentHash: "sha256:" + name}
}

func publicationCompilerFixture(t *testing.T, policies ...StoredResourcePolicy) ResolvedOrganization {
	t.Helper()
	orgID := "org:acme"
	global := selectorTestAttestation(t, orgID, "catalog_item", "core/payments", "core@9")
	owned := selectorTestAttestation(t, orgID, "catalog_item", "component/acme--payments", "2")
	owned.Ownership = OwnershipOrganization
	owned.Source = "platform"
	organization := authz.ResourceRef{OrgID: "org:acme", Kind: "organization", ID: "acme"}
	clusters := map[string]ResourceAttestation{}
	for _, id := range []string{"cluster-a", "cluster-b"} {
		irn, err := NewIRN(orgID, "cluster", id)
		if err != nil {
			t.Fatal(err)
		}
		parent := organization
		clusters[id] = ResourceAttestation{Resource: ResolvedResource{IRN: irn.String(), ResourceType: "cluster", ResourceID: id, Organization: "acme"}, StoredID: id, Ownership: OwnershipOrganization, Parent: &parent}
	}
	input := ResolvedOrganization{
		Snapshot:            OrganizationSnapshot{OrgID: orgID, Revision: 4, ResourcePolicies: policies},
		Subjects:            SubjectSnapshot{Users: map[string]struct{}{}, Teams: map[string]string{}},
		IdentityResolutions: map[string]StatementResolution{}, PublicationResolutions: map[string]StatementResolution{},
	}
	for _, stored := range policies {
		for _, statement := range stored.Policy.Statements {
			selection, err := classifyStatementSelection(orgID, statement.Resources, statement.ResourceSelector)
			if err != nil {
				t.Fatal(err)
			}
			var attestations []ResourceAttestation
			for _, candidate := range []ResourceAttestation{global, owned} {
				if selection.Mode != selectionExact || selection.Resources[0].ResourceID == candidate.Resource.ResourceID {
					attestations = append(attestations, candidate)
				}
			}
			resolved, err := finishStatementResolution(orgID, selection, attestations)
			if err != nil {
				t.Fatal(err)
			}
			for _, id := range statement.ClusterIDs {
				resolved.Clusters = append(resolved.Clusters, clusters[id])
			}
			input.PublicationResolutions[publicationResolutionKey(stored.Policy.Name, statement.Sid)] = resolved
		}
	}
	return input
}

func publicationForResource(compiled Compilation, resourceID string) PublicationDecision {
	for _, decision := range compiled.Publications {
		if decision.Resource.ID == resourceID {
			return decision
		}
	}
	return PublicationDecision{}
}

func publicationForPath(compiled Compilation, resourceID, parentID string) PublicationDecision {
	for _, decision := range compiled.Publications {
		if decision.Resource.ID == resourceID && decision.Parent.ID == parentID {
			return decision
		}
	}
	return PublicationDecision{}
}
