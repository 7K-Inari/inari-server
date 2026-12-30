package iam

import (
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func TestCompilationExplainIdentityAndPublicationProvenance(t *testing.T) {
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.CompileResolved(identityCompilerFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	resource := authz.ResourceRef{OrgID: "org:acme", Kind: "catalog_item", ID: "core/payments"}
	query := AccessQuery{Subject: authz.Subject{OrgID: "org:acme", UserID: "alice"}, TeamIDs: []string{"11111111-1111-1111-1111-111111111111"}, Action: "catalog.items.read", Resource: resource}

	explanation, err := compiled.Explain(query)
	if err != nil {
		t.Fatal(err)
	}
	if explanation.Allowed || explanation.Reason != ExplanationUnpublished || len(explanation.IdentityAllows) == 0 {
		t.Fatalf("unpublished explanation = %+v, want identity allow with unpublished outcome", explanation)
	}

	organization := authz.ResourceRef{OrgID: "org:acme", Kind: "organization", ID: "acme"}
	edge := authz.Tuple{User: "organization:acme", Relation: authz.RelationParent, Object: "catalog_item:core/payments"}
	compiled.Publications = []PublicationDecision{{Resource: resource, Parent: organization, Ownership: OwnershipPlatform, Published: true, Edge: &edge}}
	explanation, err = compiled.Explain(query)
	if err != nil {
		t.Fatal(err)
	}
	if !explanation.Allowed || explanation.Reason != ExplanationAllow || len(explanation.Publications) != 1 {
		t.Fatalf("allowed explanation = %+v", explanation)
	}

	query.Action = "catalog.items.use"
	explanation, err = compiled.Explain(query)
	if err != nil {
		t.Fatal(err)
	}
	if explanation.Allowed || explanation.Reason != ExplanationExplicitDeny || len(explanation.IdentityDenies) == 0 {
		t.Fatalf("explicit deny explanation = %+v", explanation)
	}

	query.Action = "catalog.items.read"
	query.Subject.UserID = "bob"
	query.TeamIDs = nil
	explanation, err = compiled.Explain(query)
	if err != nil {
		t.Fatal(err)
	}
	if explanation.Allowed || explanation.Reason != ExplanationDefaultDeny {
		t.Fatalf("default deny explanation = %+v", explanation)
	}

	query.Resource.OrgID = "org:other"
	if _, err := compiled.Explain(query); err == nil {
		t.Fatal("explanation accepted a cross-organization resource")
	}
}

func TestCompilationDependenciesForPolicyReturnsDetachedImpact(t *testing.T) {
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.CompileResolved(identityCompilerFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	dependencies := compiled.DependenciesForPolicy("catalog-policy")
	if len(dependencies) != 1 || len(dependencies[0].Subjects) != 2 {
		t.Fatalf("dependencies = %+v", dependencies)
	}
	dependencies[0].Subjects[0] = "mutated"
	if compiled.Dependencies[0].Subjects[0] == "mutated" {
		t.Fatal("dependency result aliases compiler state")
	}
	if got := compiled.DependenciesForPolicy("missing"); len(got) != 0 {
		t.Fatalf("missing policy dependencies = %+v", got)
	}
}
