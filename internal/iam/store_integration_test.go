//go:build integration

package iam

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/jackc/pgx/v5"
)

type iamStoreFixture struct {
	database *db.DB
	store    *Store
	orgs     []string
	teamIDs  map[string]map[string]string
}

func newIAMStoreFixture(t *testing.T) *iamStoreFixture {
	t.Helper()
	pg, err := testutil.SharedPostgres(context.Background())
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	fixture := &iamStoreFixture{database: database, store: NewStore(database), orgs: []string{"org:org-a", "org:org-b"}, teamIDs: map[string]map[string]string{}}
	ctx := context.Background()
	for _, orgID := range fixture.orgs {
		token := orgID[4:]
		if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES ($1,$2,$3,$4)`, orgID, token, token, "kc-"+token); err != nil {
			t.Fatal(err)
		}
		var legacyRoleID string
		if err := database.Pool.QueryRow(ctx, `INSERT INTO roles(org_id,name,display_name) VALUES ($1,'legacy','Legacy') RETURNING id`, orgID).Scan(&legacyRoleID); err != nil {
			t.Fatal(err)
		}
		fixture.teamIDs[orgID] = map[string]string{}
		for _, team := range []string{"org-admins", "platform-team", "developers", "viewers"} {
			var id string
			if err := database.Pool.QueryRow(ctx, `INSERT INTO teams(org_id,name,role_id,keycloak_group_path) VALUES ($1,$2,$3,$4) RETURNING id`, orgID, team, legacyRoleID, "/"+token+"/"+team).Scan(&id); err != nil {
				t.Fatal(err)
			}
			fixture.teamIDs[orgID][team] = id
		}
	}
	for _, userID := range []string{"user-a", "user-b", "user-removed"} {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO users(id) VALUES ($1)`, userID); err != nil {
			t.Fatal(err)
		}
		for _, orgID := range fixture.orgs {
			var removedAt any
			if userID == "user-removed" {
				removedAt = time.Now()
			}
			if _, err := database.Pool.Exec(ctx, `INSERT INTO organization_members(org_id,user_id,removed_at) VALUES ($1,$2,$3)`, orgID, userID, removedAt); err != nil {
				t.Fatal(err)
			}
		}
	}
	for index, orgID := range fixture.orgs {
		clusterID := fmt.Sprintf("cluster-%c", 'a'+index)
		if _, err := database.Pool.Exec(ctx, `INSERT INTO clusters(id,org_id,name) VALUES ($1,$2,$3)`, clusterID, orgID, clusterID); err != nil {
			t.Fatal(err)
		}
		if err := fixture.store.EnsureOrganization(ctx, database.Pool, orgID); err != nil {
			t.Fatalf("EnsureOrganization: %v", err)
		}
	}
	return fixture
}

type fakeResolver struct {
	err              error
	invalidResult    bool
	emptyHash        bool
	identityCalls    int
	publicationCalls int
}

func (f *fakeResolver) ResolveIdentityStatement(_ context.Context, orgID string, statement Statement) (Resolution, error) {
	f.identityCalls++
	if f.err != nil {
		return Resolution{}, f.err
	}
	resolution, err := fakeResolution(orgID, statement.Resources, statement.ResourceSelector, f.invalidResult)
	if f.emptyHash {
		resolution.SelectionHash = ""
	}
	return resolution, err
}

func (f *fakeResolver) ResolvePublicationStatement(_ context.Context, orgID string, statement ResourcePolicyStatement) (Resolution, error) {
	f.publicationCalls++
	if f.err != nil {
		return Resolution{}, f.err
	}
	resolution, err := fakeResolution(orgID, statement.Resources, statement.ResourceSelector, f.invalidResult)
	if f.emptyHash {
		resolution.SelectionHash = ""
	}
	return resolution, err
}

func fakeResolution(orgID string, resources []string, selector *ResourceSelector, invalid bool) (Resolution, error) {
	hashInput, _ := json.Marshal(struct {
		OrgID     string
		Resources []string
		Selector  *ResourceSelector
	}{orgID, resources, selector})
	sum := sha256.Sum256(hashInput)
	resolution := Resolution{SelectionHash: "sha256:" + hex.EncodeToString(sum[:]), SourceGenerations: map[string]string{"fake": "1"}}
	for _, value := range resources {
		irn, err := ParseIRN(value)
		if err != nil {
			return Resolution{}, err
		}
		if irn.WholeType {
			continue
		}
		resourceOrg := irn.Organization
		if invalid {
			resourceOrg = "other-org"
		}
		resolution.Resources = append(resolution.Resources, ResolvedResource{IRN: value, ResourceType: irn.ResourceType, ResourceID: irn.ResourceID, Organization: resourceOrg, SourceGeneration: "1"})
	}
	return resolution, nil
}

func customBundle(orgID string) Bundle {
	catalogIRN := NewWholeTypeIRN(orgID, "catalog_item")
	return Bundle{
		Policies:         []Policy{{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "custom-catalog-read"}, Statements: []Statement{{Sid: "Read", Effect: EffectAllow, Actions: []string{"catalog.items.read"}, Resources: []string{catalogIRN}}}}},
		Roles:            []Role{{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "custom-role"}, PolicyRefs: []string{"custom-catalog-read"}}},
		RoleBindings:     []RoleBinding{{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "custom-binding"}, RoleRef: "custom-role", Subjects: []Subject{{Kind: SubjectTeam, Name: "developers"}, {Kind: SubjectUser, Name: "user-a"}}}},
		ResourcePolicies: []ResourcePolicy{{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "custom-publication"}, Statements: []ResourcePolicyStatement{{Sid: "Publish", Effect: EffectAllow, Action: "catalog.items.publish", Resources: []string{catalogIRN}, ClusterIDs: []string{"cluster-a"}}}}},
	}
}

func (f *iamStoreFixture) requireRevision(t *testing.T, orgID string, want int64) {
	t.Helper()
	var got int64
	if err := f.database.Pool.QueryRow(context.Background(), `SELECT revision FROM iam_policy_sets WHERE org_id=$1`, orgID).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("revision = %d, want %d", got, want)
	}
}

func TestStoreApplyRequiresResolverAndRollsBack(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	orgID := fixture.orgs[0]
	_, err := fixture.store.ApplyBundle(context.Background(), customBundle(orgID), ApplyOptions{ExpectedRevision: 0})
	if !errors.Is(err, ErrResourceResolverRequired) {
		t.Fatalf("ApplyBundle error = %v, want ErrResourceResolverRequired", err)
	}
	fixture.requireRevision(t, orgID, 0)
	var count int
	if err := fixture.database.Pool.QueryRow(context.Background(), `SELECT count(*) FROM iam_policies WHERE org_id=$1`, orgID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("policies persisted without resolver: %d", count)
	}
	var desired int64
	if err := fixture.database.Pool.QueryRow(context.Background(), `SELECT desired_policy_revision FROM iam_projection_status WHERE org_id=$1`, orgID).Scan(&desired); err != nil {
		t.Fatal(err)
	}
	if desired != 0 {
		t.Fatalf("desired projection revision = %d after rollback", desired)
	}
}

func TestStoreApplyBundlePersistsImmutableVersionsAndNormalizedReferences(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	orgID := fixture.orgs[0]
	resolver := &fakeResolver{}
	result, err := fixture.store.ApplyBundle(context.Background(), customBundle(orgID), ApplyOptions{ExpectedRevision: 0, Actor: "alice", Source: "test", Resolver: resolver})
	if err != nil {
		t.Fatalf("ApplyBundle: %v", err)
	}
	if result.Revision != 1 || resolver.identityCalls == 0 || resolver.publicationCalls == 0 {
		t.Fatalf("result/resolver calls = %+v, %d/%d", result, resolver.identityCalls, resolver.publicationCalls)
	}
	policy, err := fixture.store.GetPolicy(context.Background(), orgID, "custom-catalog-read")
	if err != nil || policy.ActiveVersion != 1 || policy.Origin != OriginCustom || policy.ResolutionHash == "" {
		t.Fatalf("stored Policy = %+v, %v", policy, err)
	}
	role, err := fixture.store.GetRole(context.Background(), orgID, "custom-role")
	if err != nil || role.ActiveVersion != 1 {
		t.Fatalf("stored Role = %+v, %v", role, err)
	}
	binding, err := fixture.store.GetRoleBinding(context.Background(), orgID, "custom-binding")
	if err != nil || !binding.Active || len(binding.Binding.Subjects) != 2 {
		t.Fatalf("stored binding = %+v, %v", binding, err)
	}
	resourcePolicy, err := fixture.store.GetResourcePolicy(context.Background(), orgID, "custom-publication")
	if err != nil || resourcePolicy.Ownership != OwnershipOrganization || resourcePolicy.ResolutionHash == "" {
		t.Fatalf("stored ResourcePolicy = %+v, %v", resourcePolicy, err)
	}
	var refs, teams, users, clusters int
	if err := fixture.database.Pool.QueryRow(context.Background(), `SELECT
		(SELECT count(*) FROM iam_role_version_policy_refs WHERE org_id=$1),
		(SELECT count(*) FROM iam_role_binding_version_teams WHERE org_id=$1),
		(SELECT count(*) FROM iam_role_binding_version_users WHERE org_id=$1),
		(SELECT count(*) FROM iam_resource_policy_version_clusters WHERE org_id=$1)`, orgID).Scan(&refs, &teams, &users, &clusters); err != nil {
		t.Fatal(err)
	}
	if refs != 1 || teams != 1 || users != 1 || clusters != 1 {
		t.Fatalf("normalized refs = %d/%d/%d/%d", refs, teams, users, clusters)
	}

	updated := customBundle(orgID)
	updated.Roles = nil
	updated.RoleBindings = nil
	updated.ResourcePolicies = nil
	updated.Policies[0].Description = "version two"
	result, err = fixture.store.ApplyBundle(context.Background(), updated, ApplyOptions{ExpectedRevision: 1, Resolver: resolver})
	if err != nil || result.Revision != 2 {
		t.Fatalf("second apply = %+v, %v", result, err)
	}
	policy, _ = fixture.store.GetPolicy(context.Background(), orgID, "custom-catalog-read")
	if policy.ActiveVersion != 2 || policy.Policy.Description != "version two" {
		t.Fatalf("active Policy after update = %+v", policy)
	}
	var oldHash, oldDescription string
	if err := fixture.database.Pool.QueryRow(context.Background(), `SELECT content_hash,COALESCE(document->>'description','') FROM iam_policy_versions WHERE org_id=$1 AND policy_id=$2 AND version=1`, orgID, policy.ID).Scan(&oldHash, &oldDescription); err != nil {
		t.Fatal(err)
	}
	if oldHash == "" || oldHash == policy.ContentHash || oldDescription != "" {
		t.Fatalf("old version changed: hash=%s description=%q", oldHash, oldDescription)
	}
	if _, err := fixture.database.Pool.Exec(context.Background(), `UPDATE iam_policy_versions SET document='{}' WHERE org_id=$1 AND policy_id=$2 AND version=1`, orgID, policy.ID); err == nil {
		t.Fatal("immutable Policy version was updated")
	}
	if _, err := fixture.database.Pool.Exec(context.Background(), `DELETE FROM iam_policy_versions WHERE org_id=$1 AND policy_id=$2 AND version=1`, orgID, policy.ID); err == nil {
		t.Fatal("immutable Policy version was deleted")
	}
}

func TestStoreResolverFailureAndInvalidResultAreAtomic(t *testing.T) {
	for _, test := range []struct {
		name     string
		resolver *fakeResolver
		exact    bool
	}{
		{name: "resolver error", resolver: &fakeResolver{err: errors.New("inventory unavailable")}},
		{name: "invalid exact ownership", resolver: &fakeResolver{invalidResult: true}, exact: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newIAMStoreFixture(t)
			orgID := fixture.orgs[0]
			bundle := customBundle(orgID)
			if test.exact {
				bundle.ResourcePolicies = nil
				bundle.Policies[0].Statements[0].Resources = []string{"irn:inari:catalog:org-a:catalog_item/item-a"}
			}
			_, err := fixture.store.ApplyBundle(context.Background(), bundle, ApplyOptions{ExpectedRevision: 0, Resolver: test.resolver})
			if !errors.Is(err, ErrResourceResolution) {
				t.Fatalf("error = %v, want ErrResourceResolution", err)
			}
			fixture.requireRevision(t, orgID, 0)
		})
	}
}

func TestStoreZeroMatchSelectorRequiresResolverAttestation(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	selectorPolicy := func(orgID string) Policy {
		return Policy{
			DocumentMeta: DocumentMeta{OrgID: orgID, Name: "dynamic-catalog"},
			Statements: []Statement{{
				Sid: "Dynamic", Effect: EffectAllow, Actions: []string{"catalog.items.read"},
				ResourceSelector: &ResourceSelector{ResourceType: "catalog_item", Source: "curated"},
			}},
		}
	}
	orgA := fixture.orgs[0]
	if _, err := fixture.store.ApplyBundle(context.Background(), Bundle{Policies: []Policy{selectorPolicy(orgA)}}, ApplyOptions{ExpectedRevision: 0, Resolver: &fakeResolver{}}); err != nil {
		t.Fatalf("valid zero-match selector was rejected: %v", err)
	}
	orgB := fixture.orgs[1]
	if _, err := fixture.store.ApplyBundle(context.Background(), Bundle{Policies: []Policy{selectorPolicy(orgB)}}, ApplyOptions{ExpectedRevision: 0, Resolver: &fakeResolver{emptyHash: true}}); !errors.Is(err, ErrResourceResolution) {
		t.Fatalf("missing selector attestation error = %v", err)
	}
	fixture.requireRevision(t, orgB, 0)
}

func TestStoreRoleBindingOnlyNeedsNoResolverAndRejectsInactiveSubjects(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	orgID := fixture.orgs[0]
	resolver := &fakeResolver{}
	base := customBundle(orgID)
	base.RoleBindings = nil
	base.ResourcePolicies = nil
	if _, err := fixture.store.ApplyBundle(context.Background(), base, ApplyOptions{ExpectedRevision: 0, Resolver: resolver}); err != nil {
		t.Fatal(err)
	}
	binding := RoleBinding{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "user-binding"}, RoleRef: "custom-role", Subjects: []Subject{{Kind: SubjectUser, Name: "user-a"}}}
	if _, err := fixture.store.ApplyBundle(context.Background(), Bundle{RoleBindings: []RoleBinding{binding}}, ApplyOptions{ExpectedRevision: 1}); err != nil {
		t.Fatalf("RoleBinding-only apply required a resolver: %v", err)
	}
	binding.Name = "removed-user"
	binding.Subjects[0].Name = "user-removed"
	if _, err := fixture.store.ApplyBundle(context.Background(), Bundle{RoleBindings: []RoleBinding{binding}}, ApplyOptions{ExpectedRevision: 2}); !errors.Is(err, ErrInactiveSubject) {
		t.Fatalf("inactive user error = %v", err)
	}
	fixture.requireRevision(t, orgID, 2)
}

func TestStoreSeedDefaultsAreIndependentReadOnlyAndIdempotent(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	for _, orgID := range fixture.orgs {
		result, err := fixture.store.SeedDefaultsAtomic(context.Background(), orgID, &fakeResolver{})
		if err != nil || result.Revision != 1 {
			t.Fatalf("SeedDefaults(%s) = %+v, %v", orgID, result, err)
		}
	}
	ctx := context.Background()
	for _, orgID := range fixture.orgs {
		var policies, roles, bindings, resourcePolicies, grants int
		if err := fixture.database.Pool.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM iam_policies WHERE org_id=$1),
			(SELECT count(*) FROM iam_roles WHERE org_id=$1),
			(SELECT count(*) FROM iam_role_bindings WHERE org_id=$1),
			(SELECT count(*) FROM iam_resource_policies WHERE org_id=$1),
			(SELECT count(*) FROM cluster_access_grants WHERE org_id=$1)`, orgID).Scan(&policies, &roles, &bindings, &resourcePolicies, &grants); err != nil {
			t.Fatal(err)
		}
		if policies != 33 || roles != 4 || bindings != 4 || resourcePolicies != 2 || grants != 0 {
			t.Fatalf("default counts for %s = %d/%d/%d/%d grants=%d", orgID, policies, roles, bindings, resourcePolicies, grants)
		}
		result, err := fixture.store.SeedDefaultsAtomic(context.Background(), orgID, &fakeResolver{})
		if err != nil || result.Revision != 1 {
			t.Fatalf("idempotent seed = %+v, %v", result, err)
		}
	}
	var idA, idB string
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT id FROM iam_policies WHERE org_id=$1 AND name='admin-library'`, fixture.orgs[0]).Scan(&idA); err == nil {
		t.Fatal("unexpected admin-library row")
	}
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT id FROM iam_policies WHERE org_id=$1 AND name='organization-read'`, fixture.orgs[0]).Scan(&idA); err != nil {
		t.Fatal(err)
	}
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT id FROM iam_policies WHERE org_id=$1 AND name='organization-read'`, fixture.orgs[1]).Scan(&idB); err != nil {
		t.Fatal(err)
	}
	if idA == idB {
		t.Fatal("organizations share default Policy rows")
	}
	policy, _ := fixture.store.GetPolicy(ctx, fixture.orgs[0], "organization-read")
	update := policy.Policy
	update.Description = "attempted edit"
	if _, err := fixture.store.ApplyBundle(ctx, Bundle{Policies: []Policy{update}}, ApplyOptions{ExpectedRevision: 1, Resolver: &fakeResolver{}}); !errors.Is(err, ErrDefaultReadOnly) {
		t.Fatalf("default update error = %v", err)
	}
	if _, err := fixture.database.Pool.Exec(ctx, `DELETE FROM iam_policies WHERE id=$1`, idA); err == nil {
		t.Fatal("default Policy was directly deleted")
	}
}

func TestStoreSeedDefaultsMissingResolverRollsBack(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	orgID := fixture.orgs[0]
	if _, err := fixture.store.SeedDefaultsAtomic(context.Background(), orgID, nil); !errors.Is(err, ErrResourceResolverRequired) {
		t.Fatalf("seed error = %v", err)
	}
	fixture.requireRevision(t, orgID, 0)
	var count int
	if err := fixture.database.Pool.QueryRow(context.Background(), `SELECT count(*) FROM iam_policies WHERE org_id=$1`, orgID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("partial seed persisted %d Policies", count)
	}
}

func TestStoreResourcePolicySharesClusterAcrossStatements(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	orgID := fixture.orgs[0]
	policy := customBundle(orgID).ResourcePolicies[0]
	policy.Statements[0].Resources = []string{"irn:inari:catalog:org-a:catalog_item/item-a"}
	policy.Statements = append(policy.Statements, ResourcePolicyStatement{
		Sid: "PublishSecond", Effect: EffectAllow, Action: "catalog.items.publish",
		Resources: []string{"irn:inari:catalog:org-a:catalog_item/item-b"}, ClusterIDs: []string{"cluster-a"},
	})
	result, err := fixture.store.ApplyBundle(context.Background(), Bundle{ResourcePolicies: []ResourcePolicy{policy}}, ApplyOptions{ExpectedRevision: 0, Resolver: &fakeResolver{}})
	if err != nil || result.Revision != 1 {
		t.Fatalf("ApplyBundle with a shared cluster scope = %+v, %v", result, err)
	}
	var clusters int
	if err := fixture.database.Pool.QueryRow(context.Background(), `SELECT count(*) FROM iam_resource_policy_version_clusters WHERE org_id=$1`, orgID).Scan(&clusters); err != nil {
		t.Fatal(err)
	}
	if clusters != 1 {
		t.Fatalf("normalized cluster scopes = %d, want one version-level cluster", clusters)
	}
	stored, err := fixture.store.GetResourcePolicy(context.Background(), orgID, policy.Name)
	if err != nil || len(stored.Policy.Statements) != 2 {
		t.Fatalf("stored ResourcePolicy = %+v, %v", stored, err)
	}
	for _, statement := range stored.Policy.Statements {
		if len(statement.ClusterIDs) != 1 || statement.ClusterIDs[0] != "cluster-a" {
			t.Fatalf("statement lost its cluster scope: %+v", statement)
		}
	}
}

func TestStoreApplyPlatformResourcePolicyOwnership(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	orgID := fixture.orgs[0]
	policy := customBundle(orgID).ResourcePolicies[0]
	result, err := fixture.store.ApplyPlatformResourcePolicy(context.Background(), policy, ApplyOptions{ExpectedRevision: 0, Resolver: &fakeResolver{}})
	if err != nil || result.Revision != 1 {
		t.Fatalf("platform apply = %+v, %v", result, err)
	}
	stored, err := fixture.store.GetResourcePolicy(context.Background(), orgID, policy.Name)
	if err != nil || stored.Ownership != OwnershipPlatform || stored.Origin != OriginCustom {
		t.Fatalf("platform ResourcePolicy = %+v, %v", stored, err)
	}
}

func TestStoreDeleteHonorsActiveDependenciesAndDefaults(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	orgID := fixture.orgs[0]
	if _, err := fixture.store.ApplyBundle(context.Background(), customBundle(orgID), ApplyOptions{ExpectedRevision: 0, Resolver: &fakeResolver{}}); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.store.DeletePolicy(context.Background(), orgID, "custom-catalog-read", 1); !errors.Is(err, ErrConflict) {
		t.Fatalf("referenced Policy delete = %v", err)
	}
	if result, err := fixture.store.DeleteRoleBinding(context.Background(), orgID, "custom-binding", 1); err != nil || result.Revision != 2 {
		t.Fatalf("binding delete = %+v, %v", result, err)
	}
	if result, err := fixture.store.DeleteRole(context.Background(), orgID, "custom-role", 2); err != nil || result.Revision != 3 {
		t.Fatalf("Role delete = %+v, %v", result, err)
	}
	if result, err := fixture.store.DeletePolicy(context.Background(), orgID, "custom-catalog-read", 3); err != nil || result.Revision != 4 {
		t.Fatalf("Policy delete = %+v, %v", result, err)
	}
	if _, err := fixture.store.GetPolicy(context.Background(), orgID, "custom-catalog-read"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted Policy get = %v", err)
	}
	var versions int
	if err := fixture.database.Pool.QueryRow(context.Background(), `SELECT count(*) FROM iam_policy_versions WHERE org_id=$1`, orgID).Scan(&versions); err != nil {
		t.Fatal(err)
	}
	if versions != 1 {
		t.Fatalf("tombstone removed immutable history: %d", versions)
	}
}

func TestStoreCrossOrganizationReferenceFailsClosed(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	orgA, orgB := fixture.orgs[0], fixture.orgs[1]
	bundle := customBundle(orgA)
	bundle.Roles = nil
	bundle.RoleBindings = nil
	bundle.ResourcePolicies = nil
	if _, err := fixture.store.ApplyBundle(context.Background(), bundle, ApplyOptions{ExpectedRevision: 0, Resolver: &fakeResolver{}}); err != nil {
		t.Fatal(err)
	}
	crossRole := Role{DocumentMeta: DocumentMeta{OrgID: orgB, Name: "cross-role"}, PolicyRefs: []string{"custom-catalog-read"}}
	if _, err := fixture.store.ApplyBundle(context.Background(), Bundle{Roles: []Role{crossRole}}, ApplyOptions{ExpectedRevision: 0}); !errors.Is(err, ErrInvalidReference) {
		t.Fatalf("cross-org reference error = %v", err)
	}
	fixture.requireRevision(t, orgB, 0)
}

func TestStoreImmutabilityRejectsNormalizedRefMutation(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	orgID := fixture.orgs[0]
	if _, err := fixture.store.ApplyBundle(context.Background(), customBundle(orgID), ApplyOptions{ExpectedRevision: 0, Resolver: &fakeResolver{}}); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.database.Pool.Exec(context.Background(), `DELETE FROM iam_role_version_policy_refs WHERE org_id=$1`, orgID); err == nil {
		t.Fatal("normalized Role policyRef was deleted")
	}
	if _, err := fixture.database.Pool.Exec(context.Background(), `UPDATE iam_role_binding_version_teams SET team_id=team_id WHERE org_id=$1`, orgID); err == nil {
		t.Fatal("normalized binding team subject was updated")
	}
}

func TestStoreRollbackOnTransactionCancellation(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	orgID := fixture.orgs[0]
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fixture.store.ApplyBundle(ctx, customBundle(orgID), ApplyOptions{ExpectedRevision: 0, Resolver: &fakeResolver{}}); err == nil {
		t.Fatal("canceled apply succeeded")
	}
	fixture.requireRevision(t, orgID, 0)
}

func TestStoreOrganizationDeletionRequiresDeletingStateAndCascadesHistory(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	ctx := context.Background()
	orgID := fixture.orgs[0]
	if _, err := fixture.store.ApplyBundle(ctx, customBundle(orgID), ApplyOptions{ExpectedRevision: 0, Resolver: &fakeResolver{}}); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.database.Pool.Exec(ctx, `DELETE FROM organizations WHERE id=$1`, orgID); err == nil {
		t.Fatal("active organization with IAM history was deleted")
	}
	if _, err := fixture.database.Pool.Exec(ctx, `UPDATE organizations SET status='deleting' WHERE id=$1`, orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.database.Pool.Exec(ctx, `DELETE FROM organizations WHERE id=$1`, orgID); err != nil {
		t.Fatalf("deleting organization could not cascade IAM history: %v", err)
	}
	var organizations, versions int
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM organizations WHERE id=$1),
		(SELECT count(*) FROM iam_policy_versions WHERE org_id=$1)`, orgID).Scan(&organizations, &versions); err != nil {
		t.Fatal(err)
	}
	if organizations != 0 || versions != 0 {
		t.Fatalf("organization deletion left %d organizations and %d Policy versions", organizations, versions)
	}
}

func TestStoreUsesComposableTransaction(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	orgID := fixture.orgs[0]
	err := fixture.database.WithTx(context.Background(), func(tx pgx.Tx) error {
		_, err := fixture.store.SeedDefaults(context.Background(), tx, orgID, &fakeResolver{})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	fixture.requireRevision(t, orgID, 1)
}
