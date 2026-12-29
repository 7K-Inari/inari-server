package iam

import (
	"reflect"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func TestCompilerIdentityExpansionDeterminismAndDiff(t *testing.T) {
	input := identityCompilerFixture(t)
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.CompileResolved(input)
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled.Relationships) != 10 {
		t.Fatalf("compiled %d relationships, want 10: %+v", len(compiled.Relationships), compiled.Relationships)
	}
	team := authz.TeamMemberUserset("11111111-1111-1111-1111-111111111111")
	orgObject := "organization:acme"
	itemObject := "catalog_item:core/payments"
	for _, subject := range []string{team, "user:alice"} {
		for _, tuple := range []authz.Tuple{
			{User: subject, Relation: "allow_catalog_items_read", Object: orgObject},
			{User: subject, Relation: "allow_catalog_items_use", Object: orgObject},
			{User: subject, Relation: "allow_catalog_items_pin", Object: orgObject},
			{User: subject, Relation: "allow_catalog_items_read", Object: itemObject},
			{User: subject, Relation: "deny_catalog_items_use", Object: itemObject},
		} {
			if !containsTuple(compiled.Relationships, tuple) {
				t.Errorf("missing relationship %+v", tuple)
			}
		}
	}
	for _, tuple := range compiled.Relationships {
		if strings.Contains(tuple.User, "removed") || strings.Contains(tuple.User, "deleted") {
			t.Errorf("inactive subject received relationship %+v", tuple)
		}
	}
	if len(compiled.Provenance) != len(compiled.Relationships) {
		t.Fatalf("provenance = %d, relationships = %d", len(compiled.Provenance), len(compiled.Relationships))
	}
	if len(compiled.Dependencies) != 1 || compiled.Dependencies[0].Policy != "catalog-policy" || compiled.Dependencies[0].Role != "developer" || compiled.Dependencies[0].RoleBinding != "developers" {
		t.Fatalf("dependencies = %+v", compiled.Dependencies)
	}
	if compiled.DocumentHash == "" || compiled.ResourceHash == "" || compiled.SelectorHash == "" || compiled.PublicationHash == "" {
		t.Fatalf("canonical hashes are incomplete: %+v", compiled)
	}

	shuffled := input
	shuffled.Snapshot.Policies = append([]StoredPolicy(nil), input.Snapshot.Policies...)
	shuffled.Snapshot.Policies[0].Policy.Statements = []Statement{
		input.Snapshot.Policies[0].Policy.Statements[2],
		input.Snapshot.Policies[0].Policy.Statements[0],
		input.Snapshot.Policies[0].Policy.Statements[1],
	}
	recompiled, err := compiler.CompileResolved(shuffled)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(compiled, recompiled) {
		t.Fatal("compilation changed when statement input order changed")
	}

	withoutDeny := input
	withoutDeny.Snapshot.Policies = append([]StoredPolicy(nil), input.Snapshot.Policies...)
	withoutDeny.Snapshot.Policies[0].Policy.Statements = []Statement{
		input.Snapshot.Policies[0].Policy.Statements[0],
		input.Snapshot.Policies[0].Policy.Statements[2],
	}
	withoutDeny.IdentityResolutions = map[string]StatementResolution{}
	for key, resolution := range input.IdentityResolutions {
		if key != identityResolutionKey("catalog-policy", "DenyUse") {
			withoutDeny.IdentityResolutions[key] = resolution
		}
	}
	next, err := compiler.CompileResolved(withoutDeny)
	if err != nil {
		t.Fatal(err)
	}
	changes, err := next.Diff(compiled)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes.Retract) != 2 || len(changes.Grant) != 0 {
		t.Fatalf("diff = %+v, want two deny retractions and no grants", changes)
	}
	for _, tuple := range changes.Retract {
		if tuple.Relation != "deny_catalog_items_use" || tuple.Object != itemObject {
			t.Errorf("unexpected retraction %+v", tuple)
		}
	}
}

func TestCompilerDocumentHashIncludesCanonicalContent(t *testing.T) {
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	input := identityCompilerFixture(t)
	before, err := compiler.CompileResolved(input)
	if err != nil {
		t.Fatal(err)
	}
	input.Snapshot.Policies[0].Policy.Statements[0].Actions = []string{"catalog.items.read"}
	after, err := compiler.CompileResolved(input)
	if err != nil {
		t.Fatal(err)
	}
	if before.DocumentHash == after.DocumentHash {
		t.Fatal("document content changed while stored ContentHash stayed constant, but DocumentHash did not change")
	}
}

func TestCompilerRejectsMissingResolutionAndWorkOverflow(t *testing.T) {
	input := identityCompilerFixture(t)
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	delete(input.IdentityResolutions, identityResolutionKey("catalog-policy", "DenyUse"))
	if _, err := compiler.CompileResolved(input); err == nil {
		t.Fatal("compiler accepted a statement without its resolved selection")
	}

	limited, err := NewCompiler(CompilerLimits{MaxRelationships: 5, MaxDependencies: 10, MaxWork: 100})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := limited.CompileResolved(identityCompilerFixture(t)); err == nil || !strings.Contains(strings.ToLower(err.Error()), "limit") {
		t.Fatalf("relationship overflow error = %v, want compiler limit", err)
	}
}

func identityCompilerFixture(t *testing.T) ResolvedOrganization {
	t.Helper()
	orgID := "org:acme"
	statements := []Statement{
		{Sid: "AllowWildcard", Effect: EffectAllow, Actions: []string{"catalog.items.*"}, Resources: []string{NewWholeTypeIRN(orgID, "catalog_item")}},
		{Sid: "DenyUse", Effect: EffectDeny, Actions: []string{"catalog.items.use"}, Resources: []string{catalogItemIRN(t, orgID, "core/payments")}},
		{Sid: "AllowExact", Effect: EffectAllow, Actions: []string{"catalog.items.read"}, Resources: []string{catalogItemIRN(t, orgID, "core/payments")}},
	}
	policy := StoredPolicy{Policy: Policy{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "catalog-policy"}, Statements: statements}, ActiveVersion: 3, ContentHash: "sha256:policy"}
	role := StoredRole{Role: Role{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "developer"}, PolicyRefs: []string{"catalog-policy"}}, ActiveVersion: 2, ContentHash: "sha256:role"}
	binding := StoredRoleBinding{Binding: RoleBinding{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "developers"}, RoleRef: "developer", Subjects: []Subject{
		{Kind: SubjectTeam, Name: "developers"}, {Kind: SubjectUser, Name: "alice"}, {Kind: SubjectUser, Name: "removed"}, {Kind: SubjectTeam, Name: "deleted"},
	}}, ActiveVersion: 4, Active: true, ContentHash: "sha256:binding"}
	attestation := selectorTestAttestation(t, orgID, "catalog_item", "core/payments", "core@9")
	resolutions := map[string]StatementResolution{}
	for _, statement := range statements {
		var attestations []ResourceAttestation
		if statement.Sid != "AllowWildcard" {
			attestations = []ResourceAttestation{attestation}
		}
		resolutions[identityResolutionKey("catalog-policy", statement.Sid)] = statementResolutionForTest(t, orgID, statement, attestations)
	}
	return ResolvedOrganization{
		Snapshot:            OrganizationSnapshot{OrgID: orgID, Revision: 8, Policies: []StoredPolicy{policy}, Roles: []StoredRole{role}, RoleBindings: []StoredRoleBinding{binding}},
		Subjects:            SubjectSnapshot{Users: map[string]struct{}{"alice": {}}, Teams: map[string]string{"developers": "11111111-1111-1111-1111-111111111111"}},
		IdentityResolutions: resolutions,
	}
}

func statementResolutionForTest(t *testing.T, orgID string, statement Statement, attestations []ResourceAttestation) StatementResolution {
	t.Helper()
	selection, err := classifyStatementSelection(orgID, statement.Resources, statement.ResourceSelector)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := finishStatementResolution(orgID, selection, attestations)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func catalogItemIRN(t *testing.T, orgID, id string) string {
	t.Helper()
	irn, err := NewIRN(orgID, "catalog_item", id)
	if err != nil {
		t.Fatal(err)
	}
	return irn.String()
}

func containsTuple(tuples []authz.Tuple, want authz.Tuple) bool {
	for _, tuple := range tuples {
		if tuple == want {
			return true
		}
	}
	return false
}
