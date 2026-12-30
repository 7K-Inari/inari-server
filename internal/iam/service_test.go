package iam

import (
	"context"
	"errors"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func TestApplicationEventTypesAreStableAndUnique(t *testing.T) {
	events := ApplicationEventTypes()
	if len(events) != 9 {
		t.Fatalf("ApplicationEventTypes = %v, want nine stable events", events)
	}
	seen := map[string]struct{}{}
	for _, event := range events {
		if _, duplicate := seen[event]; duplicate {
			t.Fatalf("duplicate application event %q", event)
		}
		seen[event] = struct{}{}
	}
	if _, ok := seen["iam.projection.requested"]; !ok {
		t.Fatal("projection trigger is absent from application events")
	}
}

func TestCompareReviewedPlanConflictCategories(t *testing.T) {
	reviewed := Plan{
		OrgID: "org:acme", ExpectedPolicySetRevision: 4,
		SelectorHash: "sha256:selector", ResourceHash: "sha256:resource",
		SourceGenerationHash: "sha256:source", PublicationHash: "sha256:publication",
	}
	hash, err := hashPlanReview(reviewed)
	if err != nil {
		t.Fatal(err)
	}
	reviewed.PlanHash = hash
	for _, test := range []struct {
		name   string
		mutate func(*Plan)
		want   error
	}{
		{name: "selection", mutate: func(plan *Plan) { plan.SelectorHash = "sha256:new-selection" }, want: ErrResourceSelectionChanged},
		{name: "resource", mutate: func(plan *Plan) { plan.ResourceHash = "sha256:new-resource" }, want: ErrResourceSelectionChanged},
		{name: "source generation", mutate: func(plan *Plan) { plan.SourceGenerationHash = "sha256:new-source" }, want: ErrSourceGenerationChanged},
		{name: "publication", mutate: func(plan *Plan) { plan.PublicationHash = "sha256:new-publication" }, want: ErrPublicationChanged},
		{name: "reviewed state", mutate: func(plan *Plan) { plan.DocumentHash = "sha256:new-document" }, want: ErrStalePlan},
	} {
		t.Run(test.name, func(t *testing.T) {
			expected := reviewed
			test.mutate(&expected)
			expected.PlanHash, err = hashPlanReview(expected)
			if err != nil {
				t.Fatal(err)
			}
			if err := compareReviewedPlan(reviewed, expected); !errors.Is(err, test.want) {
				t.Fatalf("compareReviewedPlan error = %v, want %v", err, test.want)
			}
		})
	}
	tampered := reviewed
	tampered.DocumentHash = "sha256:tampered"
	if err := compareReviewedPlan(tampered, reviewed); !errors.Is(err, ErrPlanHash) {
		t.Fatalf("tampered reviewed Plan error = %v, want ErrPlanHash", err)
	}
}

func TestEffectiveEntriesLabelWholeTypeCapabilitiesAndDenyPrecedence(t *testing.T) {
	orgID := "org:acme"
	wholeType := NewWholeTypeIRN(orgID, "catalog_item")
	organization, err := NewIRN(orgID, "organization", "acme")
	if err != nil {
		t.Fatal(err)
	}
	policy := Policy{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "catalog-capability"}, Statements: []Statement{{
		Sid: "Read", Effect: EffectAllow, Actions: []string{"catalog.items.read"}, Resources: []string{wholeType},
	}}}
	snapshot := OrganizationSnapshot{OrgID: orgID, Policies: []StoredPolicy{{Policy: policy, ActiveVersion: 1}}}
	provenance := RelationshipProvenance{
		Relationship: authz.Tuple{User: "user:alice", Relation: "allow_catalog_items_read", Object: "organization:acme"},
		Subject:      "user:alice",
		Chain:        StatementProvenance{Policy: policy.Name, Sid: "Read", Effect: EffectAllow, Action: "catalog.items.read", ResourceIRN: organization.String()},
	}
	compilation := Compilation{OrgID: orgID, Provenance: []RelationshipProvenance{provenance}}
	entries, err := effectiveEntries(compilation, snapshot, "alice", nil, EffectiveRequest{})
	if err != nil || len(entries) != 1 {
		t.Fatalf("whole-type effective entries = %+v, %v", entries, err)
	}
	entry := entries[0]
	if !entry.WholeType || !entry.PublicationRequired || entry.ResourceIRN != wholeType || !entry.Explanation.Allowed {
		t.Fatalf("whole-type capability = %+v", entry)
	}
	denied := provenance
	denied.Relationship.Relation = "deny_catalog_items_read"
	denied.Chain.Effect = EffectDeny
	compilation.Provenance = append(compilation.Provenance, denied)
	entries, err = effectiveEntries(compilation, snapshot, "alice", nil, EffectiveRequest{})
	if err != nil || len(entries) != 0 {
		t.Fatalf("whole-type deny did not win: %+v, %v", entries, err)
	}
}

func TestEffectiveAccessPaginationIsStable(t *testing.T) {
	entries := []EffectiveEntry{
		{Action: "a.read", ResourceIRN: "irn:a"},
		{Action: "b.read", ResourceIRN: "irn:b"},
		{Action: "c.read", ResourceIRN: "irn:c"},
	}
	first, err := paginateEffectiveEntries(entries, "alice", 2, "")
	if err != nil || len(first.Entries) != 2 || first.NextCursor == "" {
		t.Fatalf("first page = %+v, %v", first, err)
	}
	second, err := paginateEffectiveEntries(entries, "alice", 2, first.NextCursor)
	if err != nil || len(second.Entries) != 1 || second.NextCursor != "" || second.Entries[0].Action != "c.read" {
		t.Fatalf("second page = %+v, %v", second, err)
	}
}

type failingActionChecker struct{ err error }

func (f failingActionChecker) Check(context.Context, authz.CheckRequest) (bool, error) {
	return false, f.err
}

func TestServiceActionCheckFailsClosedOnBackendError(t *testing.T) {
	backend := errors.New("OpenFGA unavailable")
	service := &Service{actions: failingActionChecker{err: backend}}
	err := service.checkAction(context.Background(), Actor{UserID: "alice"}, "org:acme", ActionIAMRead)
	if !errors.Is(err, backend) || errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("checkAction error = %v, want backend failure rather than a false deny", err)
	}
}
