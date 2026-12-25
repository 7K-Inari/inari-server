package agentfleet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/authzrebuild"
	"github.com/7K-Inari/inari-server/test/load/agentfleet/authzmatrix"
)

// PermissionMatrixStore is the read-only OpenFGA surface plus model identity.
// Write/Delete methods inherited from TupleSnapshotStore are never called.
type PermissionMatrixStore interface {
	authz.TupleSnapshotStore
	AuthorizationModelVersion() string
}

type PermissionMatrixOptions struct {
	RunID                           string
	Source                          authzrebuild.Source
	Store                           PermissionMatrixStore
	FixturePath                     string
	BindingPath                     string
	PreDeletionEvidencePath         string
	TrustedPreRegisteredManifestSHA string
	TrustedRecoveredRunManifestSHA  string
	DatabaseSchemaVersion           string
	ArtifactRoot                    string
	ExternalArtifactBase            string
}

// RunPermissionMatrix emits ONLY inari.authz-permission-matrix/v1 evidence. It
// never creates/writes FGA state or emits any other DR verification status.
func RunPermissionMatrix(ctx context.Context, opts PermissionMatrixOptions) (report authzmatrix.PermissionMatrixReport, retErr error) {
	started := time.Now().UTC()
	report = authzmatrix.PermissionMatrixReport{Schema: authzmatrix.PermissionMatrixSchema, RunID: opts.RunID, Status: "FAIL", StartedAt: started}
	defer func() {
		report.CompletedAt = time.Now().UTC()
		if err := writePermissionMatrixReport(opts.ArtifactRoot, opts.RunID, report); err != nil {
			retErr = errors.Join(retErr, err)
		}
	}()
	if !validRunID(opts.RunID) || opts.Source == nil || opts.Store == nil || opts.ArtifactRoot == "" || opts.ExternalArtifactBase == "" {
		return report, errors.New("permission matrix: run identity, complete source/store and evidence output are required")
	}
	provenance, err := LoadPermissionMatrixProvenance(opts.FixturePath, opts.BindingPath, opts.PreDeletionEvidencePath, opts.TrustedPreRegisteredManifestSHA, opts.TrustedRecoveredRunManifestSHA)
	if err != nil {
		return report, err
	}
	if opts.DatabaseSchemaVersion == "" || opts.DatabaseSchemaVersion != provenance.Binding.DatabaseSchemaVersion || opts.Store.AuthorizationModelVersion() != provenance.Binding.ModelVersion {
		return report, errors.New("permission matrix: recovered source model/schema version mismatch")
	}
	bindingRaw, err := os.ReadFile(opts.BindingPath)
	if err != nil {
		return report, err
	}
	bindingDigest := sha256.Sum256(bindingRaw)
	report.FixtureSHA256 = provenance.FixtureSHA256
	report.RecoveredBindingSHA256 = hex.EncodeToString(bindingDigest[:])
	report.RecoveredRunManifestSHA256 = provenance.Binding.RecoveredRunManifestSHA256
	report.ModelVersion = provenance.Binding.ModelVersion
	report.DatabaseSchemaVersion = provenance.Binding.DatabaseSchemaVersion

	before, err := opts.Source.LoadSnapshot(ctx)
	if err != nil {
		return report, err
	}
	beforeProjection, err := authzrebuild.BuildProjection(before)
	if err != nil {
		return report, err
	}
	report.SourceFingerprint = beforeProjection.Fingerprint()
	if _, err := authzrebuild.NewRebuilder(opts.Source, opts.Store).Verify(ctx); err != nil {
		return report, fmt.Errorf("permission matrix: tuple verification: %w", err)
	}
	actualSuperusers, err := readActualSuperusers(ctx, opts.Store)
	if err != nil {
		return report, err
	}
	input, err := buildLiveMatrixInput(before, beforeProjection, provenance, actualSuperusers)
	if err != nil {
		return report, err
	}
	matrix, err := authzmatrix.Build(input)
	if err != nil {
		return report, err
	}
	report, err = authzmatrix.Execute(ctx, opts.Store, matrix)
	if err != nil {
		return report, err
	}
	after, err := opts.Source.LoadSnapshot(ctx)
	if err != nil {
		return report, err
	}
	afterProjection, err := authzrebuild.BuildProjection(after)
	if err != nil {
		return report, err
	}
	if beforeProjection.Fingerprint() != afterProjection.Fingerprint() {
		report.Status = "FAIL"
		return report, errors.New("permission matrix: source drift detected")
	}
	afterSuperusers, err := readActualSuperusers(ctx, opts.Store)
	if err != nil {
		return report, err
	}
	if !slices.Equal(actualSuperusers, afterSuperusers) {
		report.Status = "FAIL"
		return report, errors.New("permission matrix: actual superuser drift detected")
	}
	report.StartedAt = started
	report.RunID = opts.RunID
	report.SourceFingerprint = beforeProjection.Fingerprint()
	report.FixtureSHA256 = provenance.FixtureSHA256
	report.RecoveredBindingSHA256 = hex.EncodeToString(bindingDigest[:])
	report.RecoveredRunManifestSHA256 = provenance.Binding.RecoveredRunManifestSHA256
	report.ModelVersion = provenance.Binding.ModelVersion
	report.DatabaseSchemaVersion = provenance.Binding.DatabaseSchemaVersion
	evidence := EvidenceStore{ArtifactRoot: opts.ArtifactRoot, RunID: opts.RunID, ExternalBase: opts.ExternalArtifactBase}
	raw := struct {
		Rows       []authzmatrix.Row          `json:"rows"`
		Provenance PermissionMatrixProvenance `json:"provenance"`
	}{Rows: matrix.Rows, Provenance: provenance}
	reference, err := evidence.WriteJSON("permission-matrix/raw.json", raw)
	if err != nil {
		return report, err
	}
	report.ExternalArtifacts = map[string]authzmatrix.EvidenceReference{
		"permissionMatrix/raw": {URI: reference.URI, SHA256: reference.SHA256, Bytes: reference.Bytes},
	}
	if report.Status != "PASS" {
		return report, errors.New("permission matrix: allow/deny evidence did not pass")
	}
	return report, nil
}

func buildLiveMatrixInput(snapshot authzrebuild.Snapshot, projection authzrebuild.Projection, provenance PermissionMatrixProvenance, actualSuperusers []string) (authzmatrix.MatrixInput, error) {
	input := authzmatrix.MatrixInput{
		Model: authz.ModelV1(), Desired: projection.Tuples, ActualSuperusers: actualSuperusers,
		ApprovedBreakGlass:      provenance.Binding.ApprovedBreakGlass,
		PositiveControlLinks:    map[string]string{"organization.empty": "organization.active"},
		TrustedPositiveControls: map[string]int{},
	}
	for _, control := range provenance.PreDeletion.PositiveControls {
		if control.ObservedAllow {
			input.TrustedPositiveControls[control.Class+"|"+control.Operation+"|"+control.Relation]++
		}
	}
	empty := map[string]bool{}
	for _, orgID := range provenance.Fixture.Tombstones.EmptyOrganizations {
		empty[orgID] = true
	}
	currentOrgs := map[string]string{}
	teamsByOrg := map[string]int{}
	for _, team := range snapshot.Teams {
		teamsByOrg[team.OrgID]++
	}
	activeNonEmpty := 0
	for _, organization := range snapshot.Organizations {
		currentOrgs[organization.ID] = organization.Status
		if organization.Status != "active" {
			continue
		}
		class := "organization.active"
		if empty[organization.ID] {
			if teamsByOrg[organization.ID] != 0 {
				return input, errors.New("permission matrix: declared empty organization has current teams")
			}
			class = "organization.empty"
		} else {
			activeNonEmpty++
		}
		input.Organizations = append(input.Organizations, authzmatrix.Organization{Object: authz.OrgObject(organization.ID), Class: class})
	}
	for orgID := range empty {
		if currentOrgs[orgID] != "active" {
			return input, errors.New("permission matrix: declared empty organization is not active in recovered source")
		}
	}
	if activeNonEmpty == 0 {
		return input, errors.New("permission matrix: nonempty active organization coverage is required")
	}
	for _, tombstone := range provenance.Fixture.Tombstones.DeletedOrganizations {
		if currentOrgs[tombstone.OrgID] == "active" {
			return input, errors.New("permission matrix: deleted organization remains active")
		}
		input.Organizations = append(input.Organizations, authzmatrix.Organization{Object: authz.OrgObject(tombstone.OrgID), Class: "organization.deleted"})
	}
	currentTeams := map[string]bool{}
	for _, team := range snapshot.Teams {
		currentTeams[team.TeamID] = true
		input.Teams = append(input.Teams, authzmatrix.Team{Object: authz.TeamObject(team.TeamID), Class: "team.current"})
	}
	for _, tombstone := range provenance.Fixture.Tombstones.DeletedTeams {
		if currentTeams[tombstone.TeamID] {
			return input, errors.New("permission matrix: deleted team remains in current source")
		}
		input.Teams = append(input.Teams, authzmatrix.Team{Object: authz.TeamObject(tombstone.TeamID), Class: "team.deleted"})
	}
	currentParents := map[string]bool{}
	for _, parent := range snapshot.Parents {
		object, err := canonicalLiveParentObject(parent)
		if err != nil {
			return input, err
		}
		currentParents[object] = true
		input.ParentObjects = append(input.ParentObjects, authzmatrix.ParentObject{Object: object, Class: "parent." + parent.ObjectType})
	}
	for _, tombstone := range provenance.Fixture.Tombstones.DeletedParents {
		object, err := canonicalParentTombstone(tombstone)
		if err != nil {
			return input, err
		}
		if currentParents[object] {
			return input, errors.New("permission matrix: deleted parent remains in current source")
		}
		input.ParentObjects = append(input.ParentObjects, authzmatrix.ParentObject{Object: object, Class: "parent." + tombstone.ObjectType + ".deleted", StructuralSubjects: tombstone.StructuralSubjects})
	}
	personas := []string{}
	for _, membership := range snapshot.Memberships {
		personas = append(personas, membership.UserID)
	}
	personas = append(personas, snapshot.PlatformAdmins...)
	personas = append(personas, provenance.Fixture.Tombstones.RemovedAdmins...)
	personas = append(personas, provenance.Fixture.Tombstones.Outsiders...)
	personas = append(personas, provenance.Binding.ApprovedBreakGlass...)
	for _, tombstone := range provenance.Fixture.Tombstones.DeletedTeams {
		personas = append(personas, tombstone.MemberIDs...)
	}
	input.Personas = sortedUniqueStrings(personas)
	input.RequiredClasses = []string{"platform", "list.resource_target"}
	if activeNonEmpty > 0 {
		input.RequiredClasses = append(input.RequiredClasses, "organization.active")
	}
	if len(empty) > 0 {
		input.RequiredClasses = append(input.RequiredClasses, "organization.empty")
	}
	if len(provenance.Fixture.Tombstones.DeletedOrganizations) > 0 {
		input.RequiredClasses = append(input.RequiredClasses, "organization.deleted")
	}
	if len(snapshot.Teams) > 0 {
		input.RequiredClasses = append(input.RequiredClasses, "team.current")
	}
	if len(provenance.Fixture.Tombstones.DeletedTeams) == 0 {
		return input, errors.New("permission matrix: deleted-team coverage is required")
	}
	input.RequiredClasses = append(input.RequiredClasses, "team.deleted")
	for _, managed := range authz.ManagedRelations() {
		if managed.Relation == authz.RelationParent {
			input.RequiredClasses = append(input.RequiredClasses, "parent."+managed.Object)
		}
	}
	input.RequiredClasses = sortedUniqueStrings(input.RequiredClasses)
	return input, nil
}

func canonicalLiveParentObject(parent authzrebuild.ParentRef) (string, error) {
	parentObject := authz.OrgObject(parent.OrgID)
	if parent.ObjectType == authz.TypeCatalogItem && len(parent.Owners) > 0 {
		parentObject = authz.OrgObject(parent.Owners[0])
	}
	if parent.ObjectType == authz.TypeResourceInstance {
		parentObject = authz.ClusterObject(parent.ParentID)
	}
	tuple, err := authz.ParentTuple(parent.ObjectType, parent.ObjectID, parentObject)
	if err != nil {
		return "", err
	}
	return tuple.Object, nil
}

func readActualSuperusers(ctx context.Context, store PermissionMatrixStore) ([]string, error) {
	tuples, err := store.ReadTuples(ctx, authz.ObjectPlatform, authz.RelationSuperuser)
	if err != nil {
		return nil, err
	}
	var users []string
	for _, tuple := range tuples {
		if !strings.HasPrefix(tuple.User, "user:") || strings.Contains(tuple.User, "#") {
			return nil, errors.New("permission matrix: non-user actual superuser tuple")
		}
		users = append(users, tuple.User)
	}
	return sortedUniqueStrings(users), nil
}

func sortedUniqueStrings(values []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, value := range values {
		if value != "" && !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	sort.Strings(out)
	return out
}

func writePermissionMatrixReport(root, runID string, report authzmatrix.PermissionMatrixReport) error {
	if root == "" || !validRunID(runID) {
		return errors.New("permission matrix: valid public evidence path is required")
	}
	raw, err := SanitizeArtifact(report, nil)
	if err != nil {
		return err
	}
	var pretty any
	if err := json.Unmarshal(raw, &pretty); err != nil {
		return err
	}
	raw, err = json.MarshalIndent(pretty, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Join(root, "evidence", "v1", runID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "permission-matrix.json"), append(raw, '\n'), 0o600)
}
