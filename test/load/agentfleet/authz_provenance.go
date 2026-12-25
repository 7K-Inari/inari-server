package agentfleet

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/7K-Inari/inari-server/internal/authz"
)

const (
	AuthorizationFixtureSchema = "inari.dr-authorization-fixture/v1"
	AuthorizationBindingSchema = "inari.dr-authorization-binding/v1"
	PreDeletionEvidenceSchema  = "inari.dr-pre-deletion-evidence/v1"
)

type OrganizationTombstone struct {
	OrgID string `json:"orgId"`
}

type TeamTombstone struct {
	TeamID    string   `json:"teamId"`
	OrgID     string   `json:"orgId"`
	MemberIDs []string `json:"memberIds"`
}

type ParentTombstone struct {
	ObjectType         string   `json:"objectType"`
	ObjectID           string   `json:"objectId"`
	OrgID              string   `json:"orgId"`
	ParentID           string   `json:"parentId,omitempty"`
	StructuralSubjects []string `json:"structuralSubjects"`
}

type AuthorizationTombstones struct {
	EmptyOrganizations   []string                `json:"emptyOrganizations"`
	DeletedOrganizations []OrganizationTombstone `json:"deletedOrganizations"`
	DeletedTeams         []TeamTombstone         `json:"deletedTeams"`
	DeletedParents       []ParentTombstone       `json:"deletedParents"`
	RemovedAdmins        []string                `json:"removedAdmins"`
	Outsiders            []string                `json:"outsiders"`
}

type AuthorizationFixture struct {
	Schema                      string                  `json:"schema"`
	SourceRunID                 string                  `json:"sourceRunId"`
	Issuer                      string                  `json:"issuer"`
	CapturedAt                  time.Time               `json:"capturedAt"`
	SourceSHA                   string                  `json:"sourceSha"`
	DatabaseSchemaVersion       string                  `json:"databaseSchemaVersion"`
	ModelVersion                string                  `json:"modelVersion"`
	PreRegisteredManifestSHA256 string                  `json:"preRegisteredManifestSha256"`
	PreDeletionEvidence         ArtifactReference       `json:"preDeletionEvidence"`
	Tombstones                  AuthorizationTombstones `json:"tombstones"`
}

type AuthorizationBinding struct {
	Schema                     string            `json:"schema"`
	RecoveredRunID             string            `json:"recoveredRunId"`
	Issuer                     string            `json:"issuer"`
	CapturedAt                 time.Time         `json:"capturedAt"`
	FixtureSHA256              string            `json:"fixtureSha256"`
	RecoveredRunManifestSHA256 string            `json:"recoveredRunManifestSha256"`
	RecoveryEvidenceSHA256     string            `json:"recoveryEvidenceSha256"`
	RecoveredSourceSHA         string            `json:"recoveredSourceSha"`
	DatabaseSchemaVersion      string            `json:"databaseSchemaVersion"`
	ModelVersion               string            `json:"modelVersion"`
	RecoveredSnapshot          ArtifactReference `json:"recoveredSnapshot"`
	ApprovedBreakGlass         []string          `json:"approvedBreakGlass"`
}

type ObservedPositiveControl struct {
	Class         string `json:"class"`
	Operation     string `json:"operation"`
	User          string `json:"user"`
	Relation      string `json:"relation"`
	Object        string `json:"object"`
	ObservedAllow bool   `json:"observedAllow"`
}

type PreDeletionEvidence struct {
	Schema           string                    `json:"schema"`
	CapturedAt       time.Time                 `json:"capturedAt"`
	SourceSHA        string                    `json:"sourceSha"`
	Objects          []string                  `json:"objects"`
	PositiveControls []ObservedPositiveControl `json:"positiveControls"`
}

func ValidatePermissionMatrixProvenance(fixture AuthorizationFixture, fixtureDigest string, binding AuthorizationBinding, evidence PreDeletionEvidence, trustedPreRegisteredManifest, trustedRecoveredManifest string) error {
	if fixture.Schema != AuthorizationFixtureSchema || binding.Schema != AuthorizationBindingSchema || evidence.Schema != PreDeletionEvidenceSchema {
		return errors.New("permission matrix provenance: unsupported schema")
	}
	if !validRunID(fixture.SourceRunID) || !validRunID(binding.RecoveredRunID) {
		return errors.New("permission matrix provenance: invalid source/recovered run identity")
	}
	if !exactHex(fixture.SourceSHA, 20) || binding.RecoveredSourceSHA != fixture.SourceSHA || evidence.SourceSHA != fixture.SourceSHA {
		return errors.New("permission matrix provenance: source SHA mismatch")
	}
	if fixture.Issuer == "" || binding.Issuer != fixture.Issuer {
		return errors.New("permission matrix provenance: issuer mismatch")
	}
	if fixture.CapturedAt.IsZero() || binding.CapturedAt.Before(fixture.CapturedAt) || evidence.CapturedAt.IsZero() {
		return errors.New("permission matrix provenance: invalid capture timestamps")
	}
	if fixture.DatabaseSchemaVersion == "" || binding.DatabaseSchemaVersion != fixture.DatabaseSchemaVersion || fixture.ModelVersion == "" || binding.ModelVersion != fixture.ModelVersion {
		return errors.New("permission matrix provenance: source schema/model version mismatch")
	}
	if !exactHex(fixtureDigest, 32) || binding.FixtureSHA256 != fixtureDigest {
		return errors.New("permission matrix provenance: fixture digest does not match recovered binding")
	}
	if !exactHex(fixture.PreRegisteredManifestSHA256, 32) || fixture.PreRegisteredManifestSHA256 != trustedPreRegisteredManifest {
		return errors.New("permission matrix provenance: fixture is not bound to the trusted pre-registered manifest")
	}
	if !exactHex(binding.RecoveredRunManifestSHA256, 32) || binding.RecoveredRunManifestSHA256 != trustedRecoveredManifest {
		return errors.New("permission matrix provenance: binding does not match the exact recovered run manifest")
	}
	if !exactHex(binding.RecoveryEvidenceSHA256, 32) {
		return errors.New("permission matrix provenance: recovery evidence digest is required")
	}
	if err := validateArtifactReference(fixture.PreDeletionEvidence); err != nil {
		return fmt.Errorf("permission matrix provenance: invalid pre-deletion evidence reference: %w", err)
	}
	if err := validateArtifactReference(binding.RecoveredSnapshot); err != nil {
		return fmt.Errorf("permission matrix provenance: invalid recovered evidence reference: %w", err)
	}

	objects := map[string]bool{}
	for _, object := range evidence.Objects {
		objects[object] = true
	}
	for _, orgID := range fixture.Tombstones.EmptyOrganizations {
		if orgID == "" {
			return errors.New("permission matrix provenance: empty organization identity is required")
		}
	}
	for _, tombstone := range fixture.Tombstones.DeletedOrganizations {
		object := authz.OrgObject(tombstone.OrgID)
		if !objects[object] {
			return fmt.Errorf("permission matrix provenance: deleted organization %q did not exist in cited evidence", tombstone.OrgID)
		}
		for _, permission := range authz.PermissionCatalog() {
			relation, _ := authz.PermissionRelation(permission.Slug)
			if !positiveControlExists(evidence, "organization.deleted", "check", "", relation, object) {
				return errors.New("permission matrix provenance: deleted organization lacks an observed positive control")
			}
		}
	}
	for _, tombstone := range fixture.Tombstones.DeletedTeams {
		object := authz.TeamObject(tombstone.TeamID)
		if !objects[object] {
			return fmt.Errorf("permission matrix provenance: deleted team %q did not exist in cited evidence", tombstone.TeamID)
		}
		if len(tombstone.MemberIDs) == 0 {
			return errors.New("permission matrix provenance: deleted team requires pre-deletion members")
		}
		for _, member := range tombstone.MemberIDs {
			if !positiveControlExists(evidence, "team.deleted", "check", authz.UserObject(member), authz.RelationMember, object) {
				return errors.New("permission matrix provenance: deleted team lacks an observed member positive control")
			}
		}
	}
	for _, identity := range fixture.Tombstones.RemovedAdmins {
		if !positiveControlExists(evidence, "platform", "check", authz.UserObject(identity), authz.RelationOrgCreator, authz.ObjectPlatform) {
			return errors.New("permission matrix provenance: removed admin lacks an observed org_creator positive control")
		}
	}
	for _, identity := range binding.ApprovedBreakGlass {
		if !positiveControlExists(evidence, "platform", "check", authz.UserObject(identity), authz.RelationSuperuser, authz.ObjectPlatform) {
			return errors.New("permission matrix provenance: approved break-glass identity lacks observed superuser evidence")
		}
	}
	for _, tombstone := range fixture.Tombstones.DeletedParents {
		object, err := canonicalParentTombstone(tombstone)
		if err != nil {
			return err
		}
		if !objects[object] {
			return fmt.Errorf("permission matrix provenance: deleted parent object %q did not exist in cited evidence", tombstone.ObjectID)
		}
		relations, err := modelRelationNamesForType(tombstone.ObjectType)
		if err != nil {
			return err
		}
		for _, relation := range relations {
			if relation == authz.RelationParent {
				for _, subject := range tombstone.StructuralSubjects {
					if !positiveControlExists(evidence, "parent."+tombstone.ObjectType+".deleted", "check", subject, relation, object) {
						return errors.New("permission matrix provenance: deleted structural parent lacks an observed positive control")
					}
				}
				continue
			}
			if !positiveControlExists(evidence, "parent."+tombstone.ObjectType+".deleted", "check", "", relation, object) {
				return errors.New("permission matrix provenance: deleted parent lacks an observed derived positive control")
			}
		}
	}
	return nil
}

func positiveControlExists(evidence PreDeletionEvidence, class, operation, user, relation, object string) bool {
	for _, control := range evidence.PositiveControls {
		if control.Class == class && control.Operation == operation && (user == "" || control.User == user) && control.Relation == relation && control.Object == object && control.ObservedAllow {
			return true
		}
	}
	return false
}

func canonicalParentTombstone(tombstone ParentTombstone) (string, error) {
	parent := authz.OrgObject(tombstone.OrgID)
	if tombstone.ObjectType == authz.TypeResourceInstance {
		parent = authz.ClusterObject(tombstone.ParentID)
	}
	tuple, err := authz.ParentTuple(tombstone.ObjectType, tombstone.ObjectID, parent)
	if err != nil {
		return "", fmt.Errorf("permission matrix provenance: invalid deleted parent: %w", err)
	}
	return tuple.Object, nil
}

func modelRelationNamesForType(typeName string) ([]string, error) {
	for _, definition := range authz.ModelV1().TypeDefinitions {
		if definition.Type != typeName {
			continue
		}
		if definition.Relations == nil {
			return nil, fmt.Errorf("permission matrix provenance: %s has no relations", typeName)
		}
		out := make([]string, 0, len(*definition.Relations))
		for relation := range *definition.Relations {
			out = append(out, relation)
		}
		sort.Strings(out)
		return out, nil
	}
	return nil, fmt.Errorf("permission matrix provenance: unknown parent object type %q", typeName)
}
