package agentfleet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/authzrebuild"
	"github.com/7K-Inari/inari-server/test/load/agentfleet/authzmatrix"
)

type permissionMatrixFakeStore struct {
	actual       []authz.Tuple
	evaluator    *authzmatrix.Evaluator
	modelVersion string
	writes       int
}

func (s *permissionMatrixFakeStore) Check(_ context.Context, user, relation, object string) (bool, error) {
	return s.evaluator.Check(user, relation, object)
}
func (s *permissionMatrixFakeStore) ListObjects(_ context.Context, user, relation, objectType string) ([]string, error) {
	seen := map[string]bool{}
	var objects []string
	for _, tuple := range s.actual {
		typeName, _, _ := strings.Cut(tuple.Object, ":")
		if typeName != objectType || seen[tuple.Object] {
			continue
		}
		seen[tuple.Object] = true
		allowed, err := s.evaluator.Check(user, relation, tuple.Object)
		if err != nil {
			return nil, err
		}
		if allowed {
			objects = append(objects, tuple.Object)
		}
	}
	slices.Sort(objects)
	return objects, nil
}
func (s *permissionMatrixFakeStore) ReadTuples(_ context.Context, object, relation string) ([]authz.Tuple, error) {
	var out []authz.Tuple
	for _, tuple := range s.actual {
		if tuple.Object == object && tuple.Relation == relation {
			out = append(out, tuple)
		}
	}
	return out, nil
}
func (s *permissionMatrixFakeStore) ReadAllTuples(context.Context) ([]authz.Tuple, error) {
	return slices.Clone(s.actual), nil
}
func (s *permissionMatrixFakeStore) WriteTuples(context.Context, []authz.Tuple) error {
	s.writes++
	return errors.New("write forbidden")
}
func (s *permissionMatrixFakeStore) DeleteTuples(context.Context, []authz.Tuple) error {
	s.writes++
	return errors.New("delete forbidden")
}
func (s *permissionMatrixFakeStore) AuthorizationModelVersion() string { return s.modelVersion }

type permissionMatrixSourceSequence struct {
	snapshots []authzrebuild.Snapshot
	calls     int
}

func (s *permissionMatrixSourceSequence) LoadSnapshot(context.Context) (authzrebuild.Snapshot, error) {
	index := s.calls
	s.calls++
	if index >= len(s.snapshots) {
		index = len(s.snapshots) - 1
	}
	return s.snapshots[index], nil
}

func completePermissionMatrixSnapshot() authzrebuild.Snapshot {
	adminPermissions := authz.BuiltinRolePermissions(authz.BuiltinRoleAdmin)
	return authzrebuild.Snapshot{
		Organizations: []authzrebuild.Organization{{ID: "org:acme", Status: "active"}, {ID: "org:empty", Status: "active"}, {ID: "org:deleted", Status: "deleted"}},
		Teams: []authz.TeamGroupRef{
			{TeamID: "team-admins", OrgID: "org:acme", RoleID: "role-admin", GroupPath: "tenant-acme/admins", Permissions: adminPermissions},
			{TeamID: "team-operators", OrgID: "org:acme", RoleID: "role-operator", GroupPath: "tenant-acme/operators", Permissions: []string{authz.PermTenantRead}},
		},
		Memberships:    []authzrebuild.TeamMembership{{TeamID: "team-admins", UserID: "alice"}, {TeamID: "team-operators", UserID: "bob"}},
		PlatformAdmins: []string{"current-admin"},
		Parents: []authzrebuild.ParentRef{
			{ObjectType: authz.TypeCluster, ObjectID: "cluster:c1", OrgID: "org:acme", State: "active"},
			{ObjectType: authz.TypeResourceInstance, ObjectID: "i1", OrgID: "org:acme", ParentID: "cluster:c1"},
			{ObjectType: authz.TypeCatalogItem, ObjectID: "component:acme--web", Owners: []string{"org:acme"}},
			{ObjectType: authz.TypeCloudAccount, ObjectID: "cloudaccount:a1", OrgID: "org:acme"},
			{ObjectType: authz.TypePolicyPack, ObjectID: "policypack:p1", OrgID: "org:acme"},
			{ObjectType: authz.TypeClusterSet, ObjectID: "clusterset:s1", OrgID: "org:acme"},
			{ObjectType: authz.TypeTenantZone, ObjectID: "zone:z1", OrgID: "org:acme", State: "active"},
			{ObjectType: authz.TypeExtension, ObjectID: "extension:e1", OrgID: "org:acme"},
			{ObjectType: authz.TypeRollout, ObjectID: "rollout:r1", OrgID: "org:acme"},
			{ObjectType: authz.TypeDriftEvent, ObjectID: "drift:d1", OrgID: "org:acme"},
			{ObjectType: authz.TypeResourceTarget, ObjectID: "rt1", OrgID: "org:acme"},
		},
		TargetGrants: []authzrebuild.TargetGrant{
			{OrgID: "org:acme", TargetID: "rt1", TeamID: "team-operators", Relation: "view"},
			{OrgID: "org:acme", TargetID: "rt1", TeamID: "team-operators", Relation: "use"},
			{OrgID: "org:acme", TargetID: "rt1", TeamID: "team-operators", Relation: "provision"},
		},
	}
}

func validPermissionMatrixOptions(t *testing.T) (PermissionMatrixOptions, *permissionMatrixFakeStore) {
	t.Helper()
	fixture, _, binding, evidence, pre, recovered := validProvenanceInputs()
	prePath, reference := writeVerifiedPreDeletion(t, evidence)
	fixture.PreDeletionEvidence = reference
	fixturePath := writeProvenanceJSON(t, "fixture.json", fixture)
	fixtureRaw, _ := os.ReadFile(fixturePath)
	fixtureDigest := sha256Hex(t, fixtureRaw)
	binding.FixtureSHA256 = fixtureDigest
	bindingPath := writeProvenanceJSON(t, "binding.json", binding)
	snapshot := completePermissionMatrixSnapshot()
	projection, err := authzrebuild.BuildProjection(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	actual := append(slices.Clone(projection.Tuples), authz.Tuple{User: "user:root", Relation: authz.RelationSuperuser, Object: authz.ObjectPlatform})
	evaluator, err := authzmatrix.NewEvaluator(authz.ModelV1(), projection.Tuples, []string{"root"})
	if err != nil {
		t.Fatal(err)
	}
	store := &permissionMatrixFakeStore{actual: actual, evaluator: evaluator, modelVersion: authz.ModelV1Version}
	return PermissionMatrixOptions{
		RunID: "e2e-recovered-load", Source: &permissionMatrixSourceSequence{snapshots: []authzrebuild.Snapshot{snapshot}}, Store: store,
		FixturePath: fixturePath, BindingPath: bindingPath, PreDeletionEvidencePath: prePath,
		TrustedPreRegisteredManifestSHA: pre, TrustedRecoveredRunManifestSHA: recovered,
		DatabaseSchemaVersion: "v1", ArtifactRoot: t.TempDir(), ExternalArtifactBase: "s3://evidence",
	}, store
}

func sha256Hex(t *testing.T, raw []byte) string {
	t.Helper()
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func TestRunPermissionMatrixReadOnlyPass(t *testing.T) {
	opts, store := validPermissionMatrixOptions(t)
	report, err := RunPermissionMatrix(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != "PASS" || report.GeneratedRows == 0 || report.ExecutedRows != report.GeneratedRows || report.SucceededRows != report.GeneratedRows {
		t.Fatalf("permission matrix report = %+v", report)
	}
	if report.UnexpectedAllows != 0 || report.UnexpectedDenies != 0 || report.RowErrors != 0 || report.ListObjectDifferences != 0 || report.ActualSuperusers != 1 {
		t.Fatalf("permission matrix evidence = %+v", report)
	}
	if store.writes != 0 {
		t.Fatalf("permission matrix performed %d writes", store.writes)
	}
	path := filepath.Join(opts.ArtifactRoot, "evidence", "v1", opts.RunID, "permission-matrix.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "full-verification") || strings.Contains(string(raw), "organization:acme") || strings.Contains(string(raw), "user:root") {
		t.Fatalf("public permission matrix contains forbidden evidence: %s", raw)
	}
}

func TestRunPermissionMatrixBlocksUndeclaredActualOnlySuperuser(t *testing.T) {
	opts, store := validPermissionMatrixOptions(t)
	store.actual = append(store.actual, authz.Tuple{User: "user:rogue", Relation: authz.RelationSuperuser, Object: authz.ObjectPlatform})
	if _, err := RunPermissionMatrix(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "undeclared") {
		t.Fatalf("actual-only superuser error = %v", err)
	}
}

func TestRunPermissionMatrixRejectsSourceDrift(t *testing.T) {
	opts, _ := validPermissionMatrixOptions(t)
	changed := completePermissionMatrixSnapshot()
	changed.Organizations = changed.Organizations[:1]
	opts.Source = &permissionMatrixSourceSequence{snapshots: []authzrebuild.Snapshot{completePermissionMatrixSnapshot(), completePermissionMatrixSnapshot(), changed}}
	if _, err := RunPermissionMatrix(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "drift") {
		t.Fatalf("source drift error = %v", err)
	}
}
