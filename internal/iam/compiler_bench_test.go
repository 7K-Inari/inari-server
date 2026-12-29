package iam

import (
	"fmt"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func BenchmarkCompileResolvedIdentityFanout(b *testing.B) {
	input := benchmarkIdentityInput(b, 64, 2)
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := compiler.CompileResolved(input); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCompileResolvedPublicationFanout(b *testing.B) {
	input := benchmarkPublicationInput(b, 128)
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := compiler.CompileResolved(input); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkResolveSelectionHash(b *testing.B) {
	input := benchmarkIdentityInput(b, 512, 1)
	resolution := input.IdentityResolutions[identityResolutionKey("benchmark-policy", "Select")]
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := resolutionForSelection("org:acme", resolution.Selection, resolution.Attestations); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkExplain(b *testing.B) {
	input := benchmarkIdentityInput(b, 64, 2)
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		b.Fatal(err)
	}
	compiled, err := compiler.CompileResolved(input)
	if err != nil {
		b.Fatal(err)
	}
	query := AccessQuery{
		Subject: authz.Subject{OrgID: "org:acme", UserID: "user-0"}, TeamIDs: []string{"team-0"},
		Action: "catalog.items.read", Resource: authz.ResourceRef{OrgID: "org:acme", Kind: "catalog_item", ID: "core/item-000"},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := compiled.Explain(query); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkProjectionDiff(b *testing.B) {
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		b.Fatal(err)
	}
	before, err := compiler.CompileResolved(benchmarkIdentityInput(b, 64, 2))
	if err != nil {
		b.Fatal(err)
	}
	after, err := compiler.CompileResolved(benchmarkIdentityInput(b, 64, 1))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := after.Diff(before); err != nil {
			b.Fatal(err)
		}
	}
}

func benchmarkIdentityInput(b *testing.B, resourceCount, actionCount int) ResolvedOrganization {
	b.Helper()
	orgID := "org:acme"
	actions := []string{"catalog.items.read", "catalog.items.use"}
	if actionCount == 1 {
		actions = actions[:1]
	}
	statement := Statement{Sid: "Select", Effect: EffectAllow, Actions: actions, ResourceSelector: &ResourceSelector{ResourceType: "catalog_item"}}
	attestations := make([]ResourceAttestation, 0, resourceCount)
	for index := range resourceCount {
		id := fmt.Sprintf("core/item-%03d", index)
		irn, err := NewIRN(orgID, "catalog_item", id)
		if err != nil {
			b.Fatal(err)
		}
		attestations = append(attestations, ResourceAttestation{
			Resource: ResolvedResource{IRN: irn.String(), ResourceType: "catalog_item", ResourceID: id, Organization: "acme", SourceGeneration: "core@1"},
			StoredID: id, Ownership: OwnershipPlatform, Source: "curated", SourceID: "core",
		})
	}
	selection, err := classifyStatementSelection(orgID, statement.Resources, statement.ResourceSelector)
	if err != nil {
		b.Fatal(err)
	}
	resolved, err := finishStatementResolution(orgID, selection, attestations)
	if err != nil {
		b.Fatal(err)
	}
	subjects := SubjectSnapshot{Users: map[string]struct{}{}, Teams: map[string]string{}}
	bindingSubjects := make([]Subject, 0, 8)
	for index := range 4 {
		user := fmt.Sprintf("user-%d", index)
		team := fmt.Sprintf("team-%d", index)
		subjects.Users[user] = struct{}{}
		subjects.Teams[team] = team
		bindingSubjects = append(bindingSubjects, Subject{Kind: SubjectUser, Name: user}, Subject{Kind: SubjectTeam, Name: team})
	}
	return ResolvedOrganization{
		Snapshot: OrganizationSnapshot{OrgID: orgID, Revision: 1,
			Policies:     []StoredPolicy{{Policy: Policy{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "benchmark-policy"}, Statements: []Statement{statement}}, ActiveVersion: 1, ContentHash: "sha256:policy"}},
			Roles:        []StoredRole{{Role: Role{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "benchmark-role"}, PolicyRefs: []string{"benchmark-policy"}}, ActiveVersion: 1, ContentHash: "sha256:role"}},
			RoleBindings: []StoredRoleBinding{{Binding: RoleBinding{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "benchmark-binding"}, RoleRef: "benchmark-role", Subjects: bindingSubjects}, ActiveVersion: 1, Active: true, ContentHash: "sha256:binding"}},
		},
		Subjects:            subjects,
		IdentityResolutions: map[string]StatementResolution{identityResolutionKey("benchmark-policy", "Select"): resolved},
	}
}

func benchmarkPublicationInput(b *testing.B, resourceCount int) ResolvedOrganization {
	b.Helper()
	orgID := "org:acme"
	attestations := make([]ResourceAttestation, 0, resourceCount)
	for index := range resourceCount {
		id := fmt.Sprintf("core/item-%03d", index)
		irn, err := NewIRN(orgID, "catalog_item", id)
		if err != nil {
			b.Fatal(err)
		}
		attestations = append(attestations, ResourceAttestation{
			Resource: ResolvedResource{IRN: irn.String(), ResourceType: "catalog_item", ResourceID: id, Organization: "acme", SourceGeneration: "core@1"},
			StoredID: id, Ownership: OwnershipPlatform, Source: "curated", SourceID: "core",
		})
	}
	organization := authz.ResourceRef{OrgID: "org:acme", Kind: "organization", ID: "acme"}
	clusters := map[string]ResourceAttestation{}
	for _, id := range []string{"cluster-a", "cluster-b"} {
		irn, err := NewIRN(orgID, "cluster", id)
		if err != nil {
			b.Fatal(err)
		}
		parent := organization
		clusters[id] = ResourceAttestation{Resource: ResolvedResource{IRN: irn.String(), ResourceType: "cluster", ResourceID: id, Organization: "acme"}, StoredID: id, Ownership: OwnershipOrganization, Parent: &parent}
	}
	statements := []ResourcePolicyStatement{
		publicationStatement("OrgWide", EffectAllow, NewWholeTypeIRN(orgID, "catalog_item")),
		publicationStatement("ClusterA", EffectAllow, NewWholeTypeIRN(orgID, "catalog_item"), "cluster-a"),
		publicationStatement("ClusterB", EffectAllow, NewWholeTypeIRN(orgID, "catalog_item"), "cluster-b"),
	}
	policies := []StoredResourcePolicy{
		storedPublicationPolicy("org-publication", OwnershipOrganization, statements...),
		storedPublicationPolicy("platform-publication", OwnershipPlatform, statements...),
	}
	input := ResolvedOrganization{
		Snapshot:               OrganizationSnapshot{OrgID: orgID, Revision: 1, ResourcePolicies: policies},
		Subjects:               SubjectSnapshot{Users: map[string]struct{}{}, Teams: map[string]string{}},
		PublicationResolutions: map[string]StatementResolution{},
	}
	for _, stored := range policies {
		for _, statement := range stored.Policy.Statements {
			selection, err := classifyStatementSelection(orgID, statement.Resources, statement.ResourceSelector)
			if err != nil {
				b.Fatal(err)
			}
			resolved, err := finishStatementResolution(orgID, selection, append([]ResourceAttestation(nil), attestations...))
			if err != nil {
				b.Fatal(err)
			}
			for _, id := range statement.ClusterIDs {
				resolved.Clusters = append(resolved.Clusters, clusters[id])
			}
			input.PublicationResolutions[publicationResolutionKey(stored.Policy.Name, statement.Sid)] = resolved
		}
	}
	return input
}
