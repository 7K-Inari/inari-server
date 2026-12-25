package agentfleet

import (
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func validProvenanceInputs() (AuthorizationFixture, string, AuthorizationBinding, PreDeletionEvidence, string, string) {
	artifact := ArtifactReference{URI: "s3://evidence/pre.json", SHA256: strings.Repeat("a", 64), Bytes: 100}
	fixture := AuthorizationFixture{
		Schema: AuthorizationFixtureSchema, SourceRunID: "e2e-source-load", Issuer: "recovery-owner",
		CapturedAt: time.Date(2026, 12, 24, 23, 0, 0, 0, time.UTC), SourceSHA: strings.Repeat("1", 40),
		DatabaseSchemaVersion: "v1", ModelVersion: authz.ModelV1Version,
		PreRegisteredManifestSHA256: strings.Repeat("2", 64), PreDeletionEvidence: artifact,
		Tombstones: AuthorizationTombstones{
			EmptyOrganizations:   []string{"org:empty"},
			DeletedOrganizations: []OrganizationTombstone{{OrgID: "org:deleted"}},
			DeletedTeams:         []TeamTombstone{{TeamID: "team-deleted", OrgID: "org:acme", MemberIDs: []string{"former"}}},
			DeletedParents:       []ParentTombstone{{ObjectType: authz.TypeCluster, ObjectID: "cluster:deleted", OrgID: "org:acme", StructuralSubjects: []string{"organization:acme"}}},
			RemovedAdmins:        []string{"removed-admin"}, Outsiders: []string{"outsider"},
		},
	}
	binding := AuthorizationBinding{
		Schema: AuthorizationBindingSchema, RecoveredRunID: "e2e-recovered-load", Issuer: "recovery-owner",
		CapturedAt: fixture.CapturedAt.Add(time.Hour), FixtureSHA256: strings.Repeat("3", 64),
		RecoveredRunManifestSHA256: strings.Repeat("4", 64), RecoveryEvidenceSHA256: strings.Repeat("5", 64),
		RecoveredSourceSHA: fixture.SourceSHA, DatabaseSchemaVersion: "v1", ModelVersion: authz.ModelV1Version,
		RecoveredSnapshot:  ArtifactReference{URI: "s3://evidence/recovered.json", SHA256: strings.Repeat("b", 64), Bytes: 200},
		ApprovedBreakGlass: []string{"root"},
	}
	evidence := PreDeletionEvidence{
		Schema: PreDeletionEvidenceSchema, CapturedAt: fixture.CapturedAt, SourceSHA: fixture.SourceSHA,
		Objects: []string{"organization:deleted", "team:team-deleted", "cluster:deleted"},
	}
	for _, permission := range authz.PermissionCatalog() {
		relation, _ := authz.PermissionRelation(permission.Slug)
		evidence.PositiveControls = append(evidence.PositiveControls, ObservedPositiveControl{
			Class: "organization.deleted", Operation: "check", User: "user:former", Relation: relation, Object: "organization:deleted", ObservedAllow: true,
		})
	}
	evidence.PositiveControls = append(evidence.PositiveControls,
		ObservedPositiveControl{Class: "team.deleted", Operation: "check", User: "user:former", Relation: "member", Object: "team:team-deleted", ObservedAllow: true},
		ObservedPositiveControl{Class: "platform", Operation: "check", User: "user:removed-admin", Relation: "org_creator", Object: "platform:inari", ObservedAllow: true},
		ObservedPositiveControl{Class: "platform", Operation: "check", User: "user:root", Relation: "superuser", Object: "platform:inari", ObservedAllow: true},
	)
	for _, relation := range []string{"parent", "operator", "viewer", "kubectl"} {
		user := "user:former"
		if relation == "parent" {
			user = "organization:acme"
		}
		evidence.PositiveControls = append(evidence.PositiveControls, ObservedPositiveControl{
			Class: "parent.cluster.deleted", Operation: "check", User: user, Relation: relation, Object: "cluster:deleted", ObservedAllow: true,
		})
	}
	return fixture, binding.FixtureSHA256, binding, evidence, fixture.PreRegisteredManifestSHA256, binding.RecoveredRunManifestSHA256
}

func TestValidatePermissionMatrixProvenance(t *testing.T) {
	fixture, digest, binding, evidence, pre, recovered := validProvenanceInputs()
	if err := ValidatePermissionMatrixProvenance(fixture, digest, binding, evidence, pre, recovered); err != nil {
		t.Fatalf("authenticated provenance rejected: %v", err)
	}
}

func TestValidatePermissionMatrixProvenanceNegativeControls(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*AuthorizationFixture, *string, *AuthorizationBinding, *PreDeletionEvidence, *string, *string)
		want   string
	}{
		{"pre-registration mismatch", func(_ *AuthorizationFixture, _ *string, _ *AuthorizationBinding, _ *PreDeletionEvidence, pre *string, _ *string) {
			*pre = strings.Repeat("f", 64)
		}, "pre-registered"},
		{"recovered manifest mismatch", func(_ *AuthorizationFixture, _ *string, _ *AuthorizationBinding, _ *PreDeletionEvidence, _ *string, recovered *string) {
			*recovered = strings.Repeat("f", 64)
		}, "recovered"},
		{"fixture digest mismatch", func(_ *AuthorizationFixture, digest *string, _ *AuthorizationBinding, _ *PreDeletionEvidence, _, _ *string) {
			*digest = strings.Repeat("f", 64)
		}, "fixture"},
		{"issuer mismatch", func(_ *AuthorizationFixture, _ *string, binding *AuthorizationBinding, _ *PreDeletionEvidence, _, _ *string) {
			binding.Issuer = "unknown"
		}, "issuer"},
		{"source mismatch", func(_ *AuthorizationFixture, _ *string, binding *AuthorizationBinding, _ *PreDeletionEvidence, _, _ *string) {
			binding.RecoveredSourceSHA = strings.Repeat("f", 40)
		}, "source"},
		{"tombstone never existed", func(_ *AuthorizationFixture, _ *string, _ *AuthorizationBinding, evidence *PreDeletionEvidence, _, _ *string) {
			evidence.Objects = evidence.Objects[:1]
		}, "exist"},
		{"missing positive control", func(_ *AuthorizationFixture, _ *string, _ *AuthorizationBinding, evidence *PreDeletionEvidence, _, _ *string) {
			evidence.PositiveControls = evidence.PositiveControls[1:]
		}, "positive"},
		{"false positive evidence", func(_ *AuthorizationFixture, _ *string, _ *AuthorizationBinding, evidence *PreDeletionEvidence, _, _ *string) {
			evidence.PositiveControls[0].ObservedAllow = false
		}, "positive"},
		{"missing break-glass evidence", func(_ *AuthorizationFixture, _ *string, _ *AuthorizationBinding, evidence *PreDeletionEvidence, _, _ *string) {
			evidence.PositiveControls = evidence.PositiveControls[:len(evidence.PositiveControls)-5]
		}, "break-glass"},
		{"invalid immutable evidence", func(fixture *AuthorizationFixture, _ *string, _ *AuthorizationBinding, _ *PreDeletionEvidence, _, _ *string) {
			fixture.PreDeletionEvidence.SHA256 = "bad"
		}, "evidence"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fixture, digest, binding, evidence, pre, recovered := validProvenanceInputs()
			tc.mutate(&fixture, &digest, &binding, &evidence, &pre, &recovered)
			err := ValidatePermissionMatrixProvenance(fixture, digest, binding, evidence, pre, recovered)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("negative control error = %v, want %q", err, tc.want)
			}
		})
	}
}
