package iam

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func TestCompilerRejectsInvalidActiveBindingBeforeResolverIO(t *testing.T) {
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	input := identityCompilerFixture(t)
	input.Snapshot.RoleBindings[0].Binding.OrgID = "org:other"
	resolver := &rejectingCompilerResolver{}
	compiled, err := compiler.Compile(context.Background(), input.Snapshot, resolver)
	if !errors.Is(err, ErrInvalidCompilation) {
		t.Fatalf("Compile error = %v, want ErrInvalidCompilation", err)
	}
	if resolver.calls.Load() != 0 {
		t.Fatalf("invalid binding triggered %d resolver calls", resolver.calls.Load())
	}
	if !reflect.DeepEqual(compiled, Compilation{}) {
		t.Fatalf("invalid binding produced output: %+v", compiled)
	}
}

func TestCompilerRejectsInvalidActiveRoleBindingsBeforeOutput(t *testing.T) {
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		mutate func(*ResolvedOrganization)
	}{
		{
			name: "cross organization",
			mutate: func(input *ResolvedOrganization) {
				input.Snapshot.RoleBindings[0].Binding.OrgID = "org:other"
			},
		},
		{
			name: "missing active version",
			mutate: func(input *ResolvedOrganization) {
				input.Snapshot.RoleBindings[0].ActiveVersion = 0
			},
		},
		{
			name: "malformed document",
			mutate: func(input *ResolvedOrganization) {
				input.Snapshot.RoleBindings[0].Binding.Subjects = nil
			},
		},
		{
			name: "duplicate active name",
			mutate: func(input *ResolvedOrganization) {
				input.Snapshot.RoleBindings = append(input.Snapshot.RoleBindings, input.Snapshot.RoleBindings[0])
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := identityCompilerFixture(t)
			test.mutate(&input)
			compiled, err := compiler.CompileResolved(input)
			if !errors.Is(err, ErrInvalidCompilation) {
				t.Fatalf("CompileResolved error = %v, want ErrInvalidCompilation", err)
			}
			if !reflect.DeepEqual(compiled, Compilation{}) {
				t.Fatalf("invalid binding produced output: %+v", compiled)
			}
		})
	}

	t.Run("inactive binding emits no grants", func(t *testing.T) {
		input := identityCompilerFixture(t)
		input.Snapshot.RoleBindings[0].Active = false
		compiled, err := compiler.CompileResolved(input)
		if err != nil {
			t.Fatal(err)
		}
		if len(compiled.Relationships) != 0 || len(compiled.Provenance) != 0 || len(compiled.Dependencies) != 0 {
			t.Fatalf("inactive binding produced identity output: %+v", compiled)
		}
	})
}

type structuralStreamResolver struct {
	structural []ResourceAttestation
}

func (r *structuralStreamResolver) ResolveIdentitySelection(_ context.Context, orgID string, statement Statement) (StatementResolution, error) {
	selection, err := classifyStatementSelection(orgID, statement.Resources, statement.ResourceSelector)
	if err != nil {
		return StatementResolution{}, err
	}
	var matches []ResourceAttestation
	for _, wanted := range selection.Resources {
		if wanted.WholeType {
			continue
		}
		for _, attestation := range r.structural {
			if attestation.Resource.ResourceType == wanted.ResourceType && attestation.Resource.ResourceID == wanted.ResourceID {
				matches = append(matches, attestation)
			}
		}
	}
	return finishStatementResolution(orgID, selection, matches)
}

func (r *structuralStreamResolver) ResolvePublicationSelection(context.Context, string, ResourcePolicyStatement) (StatementResolution, error) {
	return StatementResolution{}, fmt.Errorf("unexpected publication resolution")
}

func (r *structuralStreamResolver) LoadSubjectSnapshot(context.Context, string) (SubjectSnapshot, error) {
	return SubjectSnapshot{Users: map[string]struct{}{"alice": {}, "bob": {}}, Teams: map[string]string{}}, nil
}

// LoadStructuralParents is deliberately present before CompilerResolver requires
// it. The red regression proves that Compile previously ignored this stream.
func (r *structuralStreamResolver) LoadStructuralParents(context.Context, string) ([]ResourceAttestation, error) {
	return append([]ResourceAttestation(nil), r.structural...), nil
}

func structuralClusterAttestation(t *testing.T, orgID, id string) ResourceAttestation {
	t.Helper()
	irn, err := NewIRN(orgID, "cluster", id)
	if err != nil {
		t.Fatal(err)
	}
	organization, err := organizationToken(orgID)
	if err != nil {
		t.Fatal(err)
	}
	parent := authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: "organization", ID: organization}
	return ResourceAttestation{
		Resource: ResolvedResource{IRN: irn.String(), ResourceType: "cluster", ResourceID: id, Organization: organization, SourceGeneration: "generation-1"},
		StoredID: id, Ownership: OwnershipOrganization, Source: "inventory", ClusterID: id, Parent: &parent,
	}
}

func wholeTypeStructuralSnapshot(t *testing.T, orgID string, statements []Statement) OrganizationSnapshot {
	t.Helper()
	return OrganizationSnapshot{
		OrgID: orgID,
		Policies: []StoredPolicy{{
			Policy:        Policy{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "cluster-read"}, Statements: statements},
			ActiveVersion: 1, ContentHash: "sha256:policy",
		}},
		Roles: []StoredRole{{
			Role:          Role{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "reader"}, PolicyRefs: []string{"cluster-read"}},
			ActiveVersion: 1, ContentHash: "sha256:role",
		}},
		RoleBindings: []StoredRoleBinding{{
			Binding:       RoleBinding{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "readers"}, RoleRef: "reader", Subjects: []Subject{{Kind: SubjectUser, Name: "alice"}}},
			ActiveVersion: 1, Active: true, ContentHash: "sha256:binding",
		}},
	}
}

func wholeTypeStructuralStatements(t *testing.T, orgID string) []Statement {
	t.Helper()
	deniedIRN, err := NewIRN(orgID, "cluster", "cluster-denied")
	if err != nil {
		t.Fatal(err)
	}
	return []Statement{
		{Sid: "AllowAll", Effect: EffectAllow, Actions: []string{"clusters.clusters.read"}, Resources: []string{NewWholeTypeIRN(orgID, "cluster")}},
		{Sid: "DenyOne", Effect: EffectDeny, Actions: []string{"clusters.clusters.read"}, Resources: []string{deniedIRN.String()}},
	}
}

func compileWholeTypeStructuralFixture(t *testing.T) (Compilation, []authz.ResourceRef) {
	t.Helper()
	const orgID = "org:acme"
	allowed := structuralClusterAttestation(t, orgID, "cluster-allowed")
	denied := structuralClusterAttestation(t, orgID, "cluster-denied")
	statements := wholeTypeStructuralStatements(t, orgID)
	resolver := &structuralStreamResolver{structural: []ResourceAttestation{allowed, denied, allowed}}
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.Compile(context.Background(), wholeTypeStructuralSnapshot(t, orgID, statements), resolver)
	if err != nil {
		t.Fatal(err)
	}
	resources := []authz.ResourceRef{
		{OrgID: orgID, Kind: "cluster", ID: "cluster-allowed"},
		{OrgID: orgID, Kind: "cluster", ID: "cluster-denied"},
	}
	return compiled, resources
}

func TestCompilerStructuralAndPublicationParentsDeduplicate(t *testing.T) {
	input := publicationCompilerFixture(t,
		storedPublicationPolicy("org-a", OwnershipOrganization, publicationStatement("ClusterA", EffectAllow, NewWholeTypeIRN("org:acme", "catalog_item"), "cluster-a")),
		storedPublicationPolicy("platform-a", OwnershipPlatform, publicationStatement("ClusterA", EffectAllow, NewWholeTypeIRN("org:acme", "catalog_item"), "cluster-a")),
	)
	cluster := input.PublicationResolutions[publicationResolutionKey("org-a", "ClusterA")].Clusters[0]
	input.StructuralParents = []ResourceAttestation{cluster, cluster}
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.CompileResolved(input)
	if err != nil {
		t.Fatal(err)
	}
	parent := authz.Tuple{User: "organization:acme", Relation: authz.RelationParent, Object: "cluster:cluster-a"}
	count := 0
	for _, tuple := range compiled.Relationships {
		if tuple == parent {
			count++
		}
	}
	if count != 1 || len(compiled.StructuralParents) != 1 || compiled.StructuralParents[0].StoredID != "cluster-a" {
		t.Fatalf("structural/publication deduplication = count %d, provenance %+v", count, compiled.StructuralParents)
	}
	for _, decision := range compiled.Publications {
		if decision.Parent.ID == "cluster-a" && !decision.Published {
			t.Fatalf("structural deduplication removed publication: %+v", decision)
		}
	}
}

func TestCompilerWholeTypeGrantUsesIndependentStructuralStream(t *testing.T) {
	compiled, resources := compileWholeTypeStructuralFixture(t)
	allowedParent := authz.Tuple{User: "organization:acme", Relation: authz.RelationParent, Object: "cluster:cluster-allowed"}
	if !containsTuple(compiled.Relationships, allowedParent) {
		t.Fatalf("structural stream did not produce future-cluster parent: %+v", compiled.Relationships)
	}
	if len(compiled.StructuralParents) != 2 || compiled.StructuralParents[0].StoredID != "cluster-allowed" || compiled.StructuralParents[0].Source != "inventory" || compiled.StructuralParents[0].Parent == nil {
		t.Fatalf("structural provenance was not retained and deduplicated: %+v", compiled.StructuralParents)
	}
	explanation, err := compiled.Explain(AccessQuery{
		Subject: authz.Subject{OrgID: "org:acme", UserID: "alice"}, Action: "clusters.clusters.read", Resource: resources[0],
	})
	if err != nil {
		t.Fatal(err)
	}
	if !explanation.Allowed {
		t.Fatalf("whole-type grant did not cover structural cluster: %+v", explanation)
	}
}
