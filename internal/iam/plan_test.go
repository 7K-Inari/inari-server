package iam

import (
	"testing"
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
