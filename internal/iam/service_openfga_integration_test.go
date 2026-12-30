//go:build integration

package iam

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/testutil"
)

func TestServiceRealOpenFGAResourcePolicyReplacementRequiresBothDomains(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	endpoint, err := testutil.SharedOpenFGA(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	if !strings.HasPrefix(endpoint, "http://") && !strings.HasPrefix(endpoint, "https://") {
		endpoint = "http://" + endpoint
	}
	openFGA, err := authz.NewOpenFGAStoreV2(ctx, endpoint, fmt.Sprintf("iam-service-replacement-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	storeResolver, err := authz.NewOrganizationStoreResolver(openFGA)
	if err != nil {
		t.Fatal(err)
	}
	semantic, err := authz.NewDirectSemanticAuthorizer(storeResolver)
	if err != nil {
		t.Fatal(err)
	}
	fixture, service, revision := newServiceIntegrationFixture(t, integrationActionChecker{})
	service.actions = semantic
	orgID := fixture.orgs[0]
	if _, err := fixture.database.Pool.Exec(ctx, `INSERT INTO users(id) VALUES ('user-c')`); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.database.Pool.Exec(ctx, `INSERT INTO organization_members(org_id,user_id) VALUES ($1,'user-c')`, orgID); err != nil {
		t.Fatal(err)
	}
	allow := func(user string, actions ...authz.Action) {
		t.Helper()
		for _, action := range actions {
			relation, err := authz.CanonicalActionRegistry().IdentityRelation(string(action), "organization")
			if err != nil {
				t.Fatal(err)
			}
			if err := openFGA.WriteTuples(ctx, []authz.Tuple{{User: "user:" + user, Relation: "allow_" + relation, Object: authz.OrgObject(orgID)}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	allow("user-a", ActionIAMRead, ActionIAMApply, ActionCatalogResourceApply, ActionTemplateResourceApply)
	allow("user-b", ActionIAMRead, ActionTemplateResourceApply)
	allow("user-c", ActionIAMRead, ActionCatalogResourceApply)
	admin := Actor{UserID: "user-a", Source: "openfga-integration"}
	templateOnly := Actor{UserID: "user-b", Source: "openfga-integration"}
	catalogOnly := Actor{UserID: "user-c", Source: "openfga-integration"}
	withDeny := func(policy ResourcePolicy) ResourcePolicy {
		policy.Statements = append(policy.Statements, ResourcePolicyStatement{
			Sid: "DenyExisting", Effect: EffectDeny, Action: policy.Statements[0].Action,
			Resources: append([]string(nil), policy.Statements[0].Resources...),
		})
		return policy
	}
	catalog := withDeny(serviceTestResourcePolicy(orgID, "catalog-shared", "catalog.items.publish"))
	templatePolicy := withDeny(serviceTestResourcePolicy(orgID, "template-shared", "templates.templates.publish"))
	created, err := service.Plan(ctx, admin, PlanRequest{OrgID: orgID, ExpectedRevision: &revision, Bundle: Bundle{ResourcePolicies: []ResourcePolicy{catalog, templatePolicy}}})
	if err != nil {
		t.Fatal(err)
	}
	createdOutcome, err := service.Apply(ctx, admin, created, "openfga-create-shared-policies")
	if err != nil {
		t.Fatal(err)
	}
	catalogToTemplate := serviceTestResourcePolicy(orgID, catalog.Name, "templates.templates.publish")
	templateToCatalog := serviceTestResourcePolicy(orgID, templatePolicy.Name, "catalog.items.publish")
	catalogRequest := PlanRequest{OrgID: orgID, ExpectedRevision: &createdOutcome.Revision, Bundle: Bundle{ResourcePolicies: []ResourcePolicy{catalogToTemplate}}}
	templateRequest := PlanRequest{OrgID: orgID, ExpectedRevision: &createdOutcome.Revision, Bundle: Bundle{ResourcePolicies: []ResourcePolicy{templateToCatalog}}}
	catalogReviewed, err := service.Plan(ctx, admin, catalogRequest)
	if err != nil {
		t.Fatal(err)
	}
	templateReviewed, err := service.Plan(ctx, admin, templateRequest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Plan(ctx, templateOnly, catalogRequest); !errors.Is(err, ErrPermissionDenied) {
		t.Errorf("template-only catalog→template Plan error = %v, want ErrPermissionDenied", err)
	}
	if _, err := service.Apply(ctx, templateOnly, catalogReviewed, "openfga-template-only-replacement"); !errors.Is(err, ErrPermissionDenied) {
		t.Errorf("template-only catalog→template Apply error = %v, want ErrPermissionDenied", err)
	}
	if _, err := service.Plan(ctx, catalogOnly, templateRequest); !errors.Is(err, ErrPermissionDenied) {
		t.Errorf("catalog-only template→catalog Plan error = %v, want ErrPermissionDenied", err)
	}
	if _, err := service.Apply(ctx, catalogOnly, templateReviewed, "openfga-catalog-only-replacement"); !errors.Is(err, ErrPermissionDenied) {
		t.Errorf("catalog-only template→catalog Apply error = %v, want ErrPermissionDenied", err)
	}
	fixture.requireRevision(t, orgID, createdOutcome.Revision)
	for _, name := range []string{catalog.Name, templatePolicy.Name} {
		stored, err := fixture.store.GetResourcePolicy(ctx, orgID, name)
		if err != nil || stored.ActiveVersion != 1 || len(stored.Policy.Statements) != 2 {
			t.Fatalf("restricted real-OpenFGA replacement changed %s: %+v, %v", name, stored, err)
		}
	}
	var audits, events int
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM audit_events WHERE org_id=$1),
		(SELECT count(*) FROM outbox WHERE org_id=$1)`, orgID).Scan(&audits, &events); err != nil {
		t.Fatal(err)
	}
	// Two initial document events plus one aggregate/projection audit, and two
	// document events plus one projection outbox event.
	if audits != 4 || events != 3 {
		t.Fatalf("restricted real-OpenFGA replacements emitted audit=%d outbox=%d", audits, events)
	}
	if _, err := service.Apply(ctx, admin, catalogReviewed, "openfga-admin-catalog-replacement"); err != nil {
		t.Fatalf("both-domain catalog→template Apply: %v", err)
	}
	templateRequest.ExpectedRevision = nil
	templateReviewed, err = service.Plan(ctx, admin, templateRequest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Apply(ctx, admin, templateReviewed, "openfga-admin-template-replacement"); err != nil {
		t.Fatalf("both-domain template→catalog Apply: %v", err)
	}
	for name, action := range map[string]string{catalog.Name: "templates.templates.publish", templatePolicy.Name: "catalog.items.publish"} {
		stored, err := fixture.store.GetResourcePolicy(ctx, orgID, name)
		if err != nil || stored.ActiveVersion != 2 || len(stored.Policy.Statements) != 1 || stored.Policy.Statements[0].Action != action {
			t.Fatalf("both-domain replacement for %s = %+v, %v", name, stored, err)
		}
	}
	if openFGA.AuthorizationModelVersion() != authz.ModelV2Version {
		t.Fatalf("model changed during replacement authorization: %s", openFGA.AuthorizationModelVersion())
	}
}

func TestServiceRealOpenFGAAuthorizationPersonas(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	endpoint, err := testutil.SharedOpenFGA(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	if !strings.HasPrefix(endpoint, "http://") && !strings.HasPrefix(endpoint, "https://") {
		endpoint = "http://" + endpoint
	}
	openFGA, err := authz.NewOpenFGAStoreV2(ctx, endpoint, fmt.Sprintf("iam-service-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	storeResolver, err := authz.NewOrganizationStoreResolver(openFGA)
	if err != nil {
		t.Fatal(err)
	}
	semantic, err := authz.NewDirectSemanticAuthorizer(storeResolver)
	if err != nil {
		t.Fatal(err)
	}
	fixture, service, revision := newServiceIntegrationFixture(t, integrationActionChecker{})
	orgID := fixture.orgs[0]
	if _, err := fixture.database.Pool.Exec(ctx, `INSERT INTO users(id) VALUES ('user-c')`); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.database.Pool.Exec(ctx, `INSERT INTO organization_members(org_id,user_id) VALUES ($1,'user-c')`, orgID); err != nil {
		t.Fatal(err)
	}
	for user, team := range map[string]string{"user-b": "platform-team", "user-c": "developers"} {
		if _, err := fixture.database.Pool.Exec(ctx, `INSERT INTO team_memberships(org_id,team_id,user_id) VALUES ($1,$2,$3)`, orgID, fixture.teamIDs[orgID][team], user); err != nil {
			t.Fatal(err)
		}
		if err := openFGA.WriteTuples(ctx, []authz.Tuple{{User: "user:" + user, Relation: authz.RelationMember, Object: "team:" + fixture.teamIDs[orgID][team]}}); err != nil {
			t.Fatal(err)
		}
	}
	adminTeam := fixture.teamIDs[orgID]["org-admins"]
	if err := openFGA.WriteTuples(ctx, []authz.Tuple{{User: "user:user-a", Relation: authz.RelationMember, Object: "team:" + adminTeam}}); err != nil {
		t.Fatal(err)
	}
	snapshot, err := fixture.store.LoadOrganizationSnapshot(ctx, orgID)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := NewSQLResourceResolver(fixture.database.Pool, DefaultResolverLimits())
	if err != nil {
		t.Fatal(err)
	}
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	compilation, err := compiler.Compile(ctx, snapshot, resolver)
	if err != nil {
		t.Fatal(err)
	}
	writeCompilerTuples(t, ctx, openFGA, compilation.Relationships)
	service.actions = semantic

	admin := Actor{UserID: "user-a", Source: "openfga-integration"}
	if _, err := service.Plan(ctx, admin, PlanRequest{OrgID: orgID, ExpectedRevision: &revision, Bundle: Bundle{RoleBindings: []RoleBinding{{
		DocumentMeta: DocumentMeta{OrgID: orgID, Name: "openfga-backup-admin"}, RoleRef: "admin", Subjects: []Subject{{Kind: SubjectUser, Name: "user-b"}},
	}}}}); err != nil {
		t.Fatalf("organization admin identity Plan was denied by real OpenFGA: %v", err)
	}
	operator := Actor{UserID: "user-b", Source: "openfga-integration"}
	catalog := serviceTestResourcePolicy(orgID, "openfga-catalog-publication", "catalog.items.publish")
	if _, err := service.Plan(ctx, operator, PlanRequest{OrgID: orgID, ExpectedRevision: &revision, Bundle: Bundle{ResourcePolicies: []ResourcePolicy{catalog}}}); err != nil {
		t.Fatalf("operator same-domain ResourcePolicy Plan was denied by real OpenFGA: %v", err)
	}
	identityRequest := PlanRequest{OrgID: orgID, ExpectedRevision: &revision, Bundle: Bundle{RoleBindings: []RoleBinding{{
		DocumentMeta: DocumentMeta{OrgID: orgID, Name: "operator-smuggled-admin"}, RoleRef: "admin", Subjects: []Subject{{Kind: SubjectUser, Name: "user-b"}},
	}}}}
	if _, err := service.Plan(ctx, operator, identityRequest); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("operator without iam.apply smuggled an identity document: %v", err)
	}
	editor := Actor{UserID: "user-c", Source: "openfga-integration"}
	if _, err := service.ListPolicies(ctx, editor, orgID, PageOptions{}); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("editor without iam.read listed full configuration: %v", err)
	}
	organizationIRN, err := NewIRN(orgID, "organization", "org-a")
	if err != nil {
		t.Fatal(err)
	}
	effective, err := service.EffectiveAccess(ctx, editor, EffectiveRequest{OrgID: orgID, Action: "organization.read", ResourceIRN: organizationIRN.String()})
	if err != nil || len(effective.Entries) != 1 || !effective.Entries[0].Explanation.Allowed {
		t.Fatalf("editor iam.self.read effective access = %+v, %v", effective, err)
	}
	if _, err := service.PlanPlatformResourcePolicy(ctx, admin, catalog, &revision); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("tenant admin acquired curator authority through real OpenFGA Roles: %v", err)
	}
	if openFGA.AuthorizationModelVersion() != authz.ModelV2Version {
		t.Fatalf("authorization model changed during service authorization: %s", openFGA.AuthorizationModelVersion())
	}
}
