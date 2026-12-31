package iam

import (
	"errors"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func planTestSnapshot() OrganizationSnapshot {
	orgID := "org:acme"
	policy := Policy{
		DocumentMeta: DocumentMeta{OrgID: orgID, Name: "payments-read"},
		Statements: []Statement{{
			Sid: "Read", Effect: EffectAllow, Actions: []string{"catalog.items.read"},
			Resources: []string{NewWholeTypeIRN(orgID, "catalog_item")},
		}},
	}
	return OrganizationSnapshot{
		OrgID:    orgID,
		Revision: 7,
		Policies: []StoredPolicy{{
			ID: "11111111-1111-1111-1111-111111111111", Policy: policy,
			Origin: OriginCustom, ActiveVersion: 2, ContentHash: "sha256:old",
		}},
	}
}

func TestPlanCanonicalizesDocumentOrder(t *testing.T) {
	orgID := "org:acme"
	policy := func(name string) Policy {
		return Policy{DocumentMeta: DocumentMeta{OrgID: orgID, Name: name}, Statements: []Statement{{
			Sid: "Read", Effect: EffectAllow, Actions: []string{"catalog.items.read"}, Resources: []string{NewWholeTypeIRN(orgID, "catalog_item")},
		}}}
	}
	left, err := canonicalPlanRequest(PlanRequest{OrgID: orgID, Bundle: Bundle{Policies: []Policy{policy("bravo"), policy("alpha")}}}, orgID)
	if err != nil {
		t.Fatal(err)
	}
	right, err := canonicalPlanRequest(PlanRequest{OrgID: orgID, Bundle: Bundle{Policies: []Policy{policy("alpha"), policy("bravo")}}}, orgID)
	if err != nil {
		t.Fatal(err)
	}
	leftHash, err := canonicalHash(left.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	rightHash, err := canonicalHash(right.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	if leftHash != rightHash {
		t.Fatalf("equivalent document order changed canonical bundle hash: %s != %s", leftHash, rightHash)
	}
}

func TestMakePlanDeterministicAndImpactAware(t *testing.T) {
	before := planTestSnapshot()
	beforeCompilation := Compilation{
		OrgID: before.OrgID, Revision: before.Revision,
		Relationships: []authz.Tuple{{User: "user:alice", Relation: "allow_catalog_items_read", Object: "organization:acme"}},
		SelectorHash:  "sha256:selector-before", PublicationHash: "sha256:publication-before", ResourceHash: "sha256:resource-before",
	}
	beforeHash, err := canonicalSnapshotHash(before)
	if err != nil {
		t.Fatal(err)
	}
	beforeCompilation.DocumentHash = beforeHash

	updated := before.Policies[0].Policy
	updated.Description = "reviewed update"
	publication := ResourcePolicy{
		DocumentMeta: DocumentMeta{OrgID: before.OrgID, Name: "publish-payments"},
		Statements: []ResourcePolicyStatement{{
			Sid: "Publish", Effect: EffectAllow, Action: "catalog.items.publish",
			Resources: []string{NewWholeTypeIRN(before.OrgID, "catalog_item")},
		}},
	}
	request := PlanRequest{OrgID: before.OrgID, Bundle: Bundle{
		Policies: []Policy{updated},
		Roles:    []Role{{DocumentMeta: DocumentMeta{OrgID: before.OrgID, Name: "payments-reader"}, PolicyRefs: []string{"payments-read"}}},
		RoleBindings: []RoleBinding{{
			DocumentMeta: DocumentMeta{OrgID: before.OrgID, Name: "payments-alice"}, RoleRef: "payments-reader",
			Subjects: []Subject{{Kind: SubjectUser, Name: "alice"}},
		}},
		ResourcePolicies: []ResourcePolicy{publication},
	}}
	proposed, err := previewSnapshot(request, before, OwnershipOrganization)
	if err != nil {
		t.Fatal(err)
	}
	proposedHash, err := canonicalSnapshotHash(proposed)
	if err != nil {
		t.Fatal(err)
	}
	resource := authz.ResourceRef{OrgID: "org:acme", Kind: "catalog_item", ID: "core/payments"}
	parent := authz.ResourceRef{OrgID: "org:acme", Kind: "organization", ID: "acme"}
	edge := authz.Tuple{User: "organization:acme", Relation: authz.RelationParent, Object: "catalog_item:core/payments"}
	afterCompilation := Compilation{
		OrgID: before.OrgID, Revision: before.Revision,
		DocumentHash: proposedHash, SelectorHash: "sha256:selector-after", PublicationHash: "sha256:publication-after", ResourceHash: "sha256:resource-after",
		SourceGenerations: map[string]string{"catalog": "17", "discovery": "9"},
		Relationships: []authz.Tuple{
			{User: "user:alice", Relation: "allow_catalog_items_read", Object: "organization:acme"},
			{User: "user:alice", Relation: "allow_catalog_items_pin", Object: "organization:acme"}, edge,
		},
		Dependencies: []Dependency{{
			Policy: "payments-read", PolicyVersion: 3, Role: "payments-reader", RoleVersion: 1,
			RoleBinding: "payments-alice", RoleBindingVersion: 1, Subjects: []string{"user:alice"},
		}},
		Publications: []PublicationDecision{{Resource: resource, Parent: parent, Ownership: OwnershipOrganization, Published: true, Edge: &edge}},
	}
	guard := GuardrailResult{Allowed: true, RetainedAdministrators: []string{"admin-b", "admin-a"}}

	plan, err := makePlan(request, before, proposed, beforeCompilation, afterCompilation, guard)
	if err != nil {
		t.Fatalf("makePlan returned an unexpected error: %v", err)
	}
	if plan.ExpectedPolicySetRevision != 7 || plan.BaseDocumentHash != beforeHash || plan.DocumentHash != proposedHash {
		t.Fatalf("plan revision/document hashes = %+v", plan)
	}
	if !validContentHash(plan.PlanHash) || !validContentHash(plan.SourceGenerationHash) || !validContentHash(plan.Relationships.GrantHash) {
		t.Fatalf("plan fingerprints are not canonical content hashes: %+v", plan)
	}
	if plan.Relationships.Grant != 2 || plan.Relationships.Retract != 0 {
		t.Fatalf("relationship diff = %+v, want two grants", plan.Relationships)
	}
	if len(plan.DocumentChanges) != 4 || len(plan.PublicationChanges) != 1 || plan.PublicationChanges[0].Operation != "create" {
		t.Fatalf("document/publication changes = %+v / %+v", plan.DocumentChanges, plan.PublicationChanges)
	}
	if len(plan.DependencyImpact) != 3 {
		t.Fatalf("dependency impacts = %+v, want Policy, Role, and RoleBinding impact", plan.DependencyImpact)
	}
	if !plan.ApprovalRequired || !plan.Guardrail.Allowed || len(plan.Guardrail.RetainedAdministrators) != 2 {
		t.Fatalf("risk/guardrail metadata = %+v", plan)
	}

	repeat, err := makePlan(request, before, proposed, beforeCompilation, afterCompilation, guard)
	if err != nil {
		t.Fatal(err)
	}
	if repeat.PlanHash != plan.PlanHash {
		t.Fatalf("identical review produced different hashes %q and %q", plan.PlanHash, repeat.PlanHash)
	}
}

func TestPlanPreviewDeletesAndRevalidatesActiveReferences(t *testing.T) {
	before := planTestSnapshot()
	before.Roles = []StoredRole{{
		ID:     "22222222-2222-2222-2222-222222222222",
		Role:   Role{DocumentMeta: DocumentMeta{OrgID: before.OrgID, Name: "reader"}, PolicyRefs: []string{"payments-read"}},
		Origin: OriginCustom, ActiveVersion: 4, ContentHash: "sha256:role",
	}}
	before.RoleBindings = []StoredRoleBinding{{
		ID: "33333333-3333-3333-3333-333333333333",
		Binding: RoleBinding{
			DocumentMeta: DocumentMeta{OrgID: before.OrgID, Name: "alice-reader"}, RoleRef: "reader",
			Subjects: []Subject{{Kind: SubjectUser, Name: "alice"}},
		},
		Origin: OriginCustom, ActiveVersion: 2, Active: true, ContentHash: "sha256:binding",
	}}

	after, err := previewSnapshot(PlanRequest{OrgID: before.OrgID, Deletes: []DocumentRef{
		{Kind: DocumentPolicy, Name: "payments-read"},
		{Kind: DocumentRoleBinding, Name: "alice-reader"},
		{Kind: DocumentRole, Name: "reader"},
	}}, before, OwnershipOrganization)
	if err != nil {
		t.Fatalf("coordinated delete preview returned an unexpected error: %v", err)
	}
	if after.Policies[0].DeletedAt == nil || after.Roles[0].DeletedAt == nil || after.RoleBindings[0].DeletedAt == nil || after.RoleBindings[0].Active {
		t.Fatalf("delete preview did not tombstone every head and deactivate the binding: %+v", after)
	}
	if before.Policies[0].DeletedAt != nil || before.RoleBindings[0].Active != true {
		t.Fatalf("delete preview mutated before state: %+v", before)
	}

	_, err = previewSnapshot(PlanRequest{OrgID: before.OrgID, Deletes: []DocumentRef{{Kind: DocumentPolicy, Name: "payments-read"}}}, before, OwnershipOrganization)
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("deleting a still-referenced Policy error = %v, want ErrConflict", err)
	}
	_, err = previewSnapshot(PlanRequest{OrgID: before.OrgID, Deletes: []DocumentRef{{Kind: DocumentRole, Name: "reader"}}}, before, OwnershipOrganization)
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("deleting a still-bound Role error = %v, want ErrConflict", err)
	}
}

func TestPlanPreviewCreatesImmutableVersions(t *testing.T) {
	before := planTestSnapshot()
	updated := before.Policies[0].Policy
	updated.Description = "reviewed update"
	request := PlanRequest{
		OrgID: before.OrgID,
		Bundle: Bundle{
			Policies: []Policy{updated},
			Roles: []Role{{
				DocumentMeta: DocumentMeta{OrgID: before.OrgID, Name: "payments-reader"},
				PolicyRefs:   []string{"payments-read"},
			}},
			RoleBindings: []RoleBinding{{
				DocumentMeta: DocumentMeta{OrgID: before.OrgID, Name: "payments-alice"},
				RoleRef:      "payments-reader",
				Subjects:     []Subject{{Kind: SubjectUser, Name: "alice"}},
			}},
		},
	}

	after, err := previewSnapshot(request, before, OwnershipOrganization)
	if err != nil {
		t.Fatalf("previewSnapshot returned an unexpected error: %v", err)
	}
	if before.Policies[0].ActiveVersion != 2 || before.Policies[0].Policy.Description != "" {
		t.Fatalf("preview mutated the before snapshot: %+v", before.Policies[0])
	}
	if len(after.Policies) != 1 || after.Policies[0].ActiveVersion != 3 {
		t.Fatalf("updated Policy version = %+v, want immutable version 3", after.Policies)
	}
	if after.Policies[0].ContentHash == before.Policies[0].ContentHash || !validContentHash(after.Policies[0].ContentHash) {
		t.Fatalf("updated Policy content hash = %q, want a new canonical content hash", after.Policies[0].ContentHash)
	}
	if len(after.Roles) != 1 || after.Roles[0].ActiveVersion != 1 || after.Roles[0].Origin != OriginCustom {
		t.Fatalf("new Role = %+v, want custom immutable version 1", after.Roles)
	}
	if len(after.RoleBindings) != 1 || !after.RoleBindings[0].Active || after.RoleBindings[0].ActiveVersion != 1 {
		t.Fatalf("new RoleBinding = %+v, want active immutable version 1", after.RoleBindings)
	}
	if after.Revision != before.Revision {
		t.Fatalf("preview changed policy-set revision from %d to %d before apply", before.Revision, after.Revision)
	}
}
