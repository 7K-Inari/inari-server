//go:build integration

package iam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/types"
)

type integrationActionChecker struct {
	allowed map[authz.Action]bool
}

func (c integrationActionChecker) Check(_ context.Context, request authz.CheckRequest) (bool, error) {
	if request.Subject.OrgID != request.OrgID || request.Resource.OrgID != request.OrgID || request.Resource.Kind != "organization" {
		return false, nil
	}
	if len(c.allowed) == 0 {
		return true, nil
	}
	return c.allowed[request.Action], nil
}

func newServiceIntegrationFixture(t *testing.T, checker ActionChecker) (*iamStoreFixture, *Service, int64) {
	t.Helper()
	fixture := newIAMStoreFixture(t)
	orgID := fixture.orgs[0]
	resolver, err := NewSQLResourceResolver(fixture.database.Pool, DefaultResolverLimits())
	if err != nil {
		t.Fatal(err)
	}
	seeded, err := fixture.store.SeedDefaultsAtomic(context.Background(), orgID, resolver)
	if err != nil {
		t.Fatalf("SeedDefaultsAtomic: %v", err)
	}
	if _, err := fixture.database.Pool.Exec(context.Background(), `INSERT INTO team_memberships(org_id,team_id,user_id) VALUES ($1,$2,'user-a')`, orgID, fixture.teamIDs[orgID]["org-admins"]); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(fixture.database, checker, PlatformCuratorFunc(func(context.Context, string) (bool, error) { return false, nil }))
	if err != nil {
		t.Fatal(err)
	}
	return fixture, service, seeded.Revision
}

type principalActionChecker map[string]map[authz.Action]bool

func (c principalActionChecker) Check(_ context.Context, request authz.CheckRequest) (bool, error) {
	return c[request.Subject.UserID][request.Action], nil
}

func serviceTestResourcePolicy(orgID, name, action string) ResourcePolicy {
	kind := "catalog_item"
	if action == "templates.templates.publish" {
		kind = "template"
	}
	return ResourcePolicy{
		DocumentMeta: DocumentMeta{OrgID: orgID, Name: name},
		Statements: []ResourcePolicyStatement{{
			Sid: "Publish", Effect: EffectAllow, Action: action,
			Resources: []string{NewWholeTypeIRN(orgID, kind)},
		}},
	}
}

func TestServiceApplyRevalidatesResolutionAfterStoreWrites(t *testing.T) {
	fixture, service, revision := newServiceIntegrationFixture(t, integrationActionChecker{})
	ctx := context.Background()
	orgID := fixture.orgs[0]
	actor := Actor{UserID: "user-a", Source: "integration"}
	item := &types.CatalogItem{ID: "core/payments", Source: types.CatalogSourceCurated, SourceID: "core", Name: "payments", SourceGeneration: 1, SnapshotPresent: true}
	if err := upsertCatalogItemFixture(ctx, fixture.database.Pool, item); err != nil {
		t.Fatal(err)
	}
	request := PlanRequest{OrgID: orgID, ExpectedRevision: &revision, Bundle: Bundle{
		Policies: []Policy{{
			DocumentMeta: DocumentMeta{OrgID: orgID, Name: "write-race-catalog-read"},
			Statements: []Statement{{
				Sid: "Dynamic", Effect: EffectAllow, Actions: []string{"catalog.items.read"},
				ResourceSelector: &ResourceSelector{ResourceType: "catalog_item", Source: "curated", SourceID: "core"},
			}},
		}},
		Roles: []Role{{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "write-race-reader"}, PolicyRefs: []string{"write-race-catalog-read"}}},
		RoleBindings: []RoleBinding{{
			DocumentMeta: DocumentMeta{OrgID: orgID, Name: "write-race-user-b"}, RoleRef: "write-race-reader", Subjects: []Subject{{Kind: SubjectUser, Name: "user-b"}},
		}},
	}}
	plan, err := service.Plan(ctx, actor, request)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a discovery/source commit landing after the Store has resolved
	// the Policy but before the application transaction can commit.
	if _, err := fixture.database.Pool.Exec(ctx, `CREATE FUNCTION iam_test_mutate_generation() RETURNS trigger AS $$
		BEGIN UPDATE catalog_items SET source_generation=2 WHERE id='core/payments'; RETURN NEW; END;
		$$ LANGUAGE plpgsql`); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.database.Pool.Exec(ctx, `CREATE TRIGGER iam_test_mutate_generation
		AFTER INSERT ON iam_policy_versions FOR EACH ROW EXECUTE FUNCTION iam_test_mutate_generation()`); err != nil {
		t.Fatal(err)
	}
	_, err = service.Apply(ctx, actor, plan, "write-race-source-v2")
	if !errors.Is(err, ErrSourceGenerationChanged) {
		t.Fatalf("post-write resolution drift Apply error = %v, want ErrSourceGenerationChanged", err)
	}
	fixture.requireRevision(t, orgID, revision)
	if _, err := fixture.store.GetPolicy(ctx, orgID, "write-race-catalog-read"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("post-write drift persisted Policy: %v", err)
	}
	var generation int64
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT source_generation FROM catalog_items WHERE id='core/payments'`).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	if generation != 1 {
		t.Fatalf("rolled-back trigger left source generation %d, want 1", generation)
	}
	var audits, events int
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM audit_events WHERE org_id=$1),
		(SELECT count(*) FROM outbox WHERE org_id=$1)`, orgID).Scan(&audits, &events); err != nil {
		t.Fatal(err)
	}
	if audits != 0 || events != 0 {
		t.Fatalf("post-write drift left audit=%d outbox=%d rows", audits, events)
	}
}

func TestServiceApplyEventFailureRollsBackEverything(t *testing.T) {
	injected := errors.New("injected event failure")
	for _, test := range []struct {
		name   string
		inject func(*Service)
	}{
		{name: "audit", inject: func(service *Service) {
			service.audit = AuditRecorderFunc(func(context.Context, db.Querier, *types.AuditEvent) error { return injected })
		}},
		{name: "outbox", inject: func(service *Service) {
			service.appendOutbox = func(context.Context, db.Querier, string, string, any) error { return injected }
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, service, revision := newServiceIntegrationFixture(t, integrationActionChecker{})
			ctx := context.Background()
			orgID := fixture.orgs[0]
			actor := Actor{UserID: "user-a", Source: "integration"}
			plan, err := service.Plan(ctx, actor, PlanRequest{OrgID: orgID, ExpectedRevision: &revision, Bundle: Bundle{RoleBindings: []RoleBinding{{
				DocumentMeta: DocumentMeta{OrgID: orgID, Name: "event-rollback-admin"}, RoleRef: "admin", Subjects: []Subject{{Kind: SubjectUser, Name: "user-b"}},
			}}}})
			if err != nil {
				t.Fatal(err)
			}
			before, err := fixture.store.GetProjectionStatus(ctx, orgID)
			if err != nil {
				t.Fatal(err)
			}
			test.inject(service)
			_, err = service.Apply(ctx, actor, plan, "event-rollback-"+test.name)
			if !errors.Is(err, injected) {
				t.Fatalf("Apply error = %v, want injected failure", err)
			}
			fixture.requireRevision(t, orgID, revision)
			if _, err := fixture.store.GetRoleBinding(ctx, orgID, "event-rollback-admin"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("desired state survived event failure: %v", err)
			}
			after, err := fixture.store.GetProjectionStatus(ctx, orgID)
			if err != nil {
				t.Fatal(err)
			}
			if after.DesiredPolicyRevision != before.DesiredPolicyRevision || after.DesiredDocumentHash != before.DesiredDocumentHash || after.DesiredSelectorHash != before.DesiredSelectorHash || after.DesiredPublicationHash != before.DesiredPublicationHash {
				t.Fatalf("projection desired state changed after rollback: before %+v after %+v", before, after)
			}
			var audits, events int
			if err := fixture.database.Pool.QueryRow(ctx, `SELECT
				(SELECT count(*) FROM audit_events WHERE org_id=$1),
				(SELECT count(*) FROM outbox WHERE org_id=$1)`, orgID).Scan(&audits, &events); err != nil {
				t.Fatal(err)
			}
			if audits != 0 || events != 0 {
				t.Fatalf("event failure left audit=%d outbox=%d rows", audits, events)
			}
		})
	}
}

func TestServiceApplyRejectsSelectionAndSourceGenerationDrift(t *testing.T) {
	fixture, service, revision := newServiceIntegrationFixture(t, integrationActionChecker{})
	ctx := context.Background()
	orgID := fixture.orgs[0]
	actor := Actor{UserID: "user-a", Source: "integration"}
	request := PlanRequest{OrgID: orgID, ExpectedRevision: &revision, Bundle: Bundle{
		Policies: []Policy{{
			DocumentMeta: DocumentMeta{OrgID: orgID, Name: "dynamic-catalog-read"},
			Statements: []Statement{{
				Sid: "Dynamic", Effect: EffectAllow, Actions: []string{"catalog.items.read"},
				ResourceSelector: &ResourceSelector{ResourceType: "catalog_item", Source: "curated", SourceID: "core"},
			}},
		}},
		Roles: []Role{{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "dynamic-reader"}, PolicyRefs: []string{"dynamic-catalog-read"}}},
		RoleBindings: []RoleBinding{{
			DocumentMeta: DocumentMeta{OrgID: orgID, Name: "dynamic-user-b"}, RoleRef: "dynamic-reader", Subjects: []Subject{{Kind: SubjectUser, Name: "user-b"}},
		}},
	}}
	plan, err := service.Plan(ctx, actor, request)
	if err != nil {
		t.Fatal(err)
	}
	item := &types.CatalogItem{ID: "core/payments", Source: types.CatalogSourceCurated, SourceID: "core", Name: "payments", SourceGeneration: 1, SnapshotPresent: true}
	if err := upsertCatalogItemFixture(ctx, fixture.database.Pool, item); err != nil {
		t.Fatal(err)
	}
	_, err = service.Apply(ctx, actor, plan, "dynamic-selection-v1")
	if !errors.Is(err, ErrResourceSelectionChanged) {
		t.Fatalf("new selector match Apply error = %v, want ErrResourceSelectionChanged", err)
	}
	fixture.requireRevision(t, orgID, revision)
	if _, err := fixture.store.GetPolicy(ctx, orgID, "dynamic-catalog-read"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("stale selection persisted Policy: %v", err)
	}

	plan, err = service.Plan(ctx, actor, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.database.Pool.Exec(ctx, `UPDATE catalog_items SET source_generation=2 WHERE id='core/payments'`); err != nil {
		t.Fatal(err)
	}
	_, err = service.Apply(ctx, actor, plan, "dynamic-source-v2")
	if !errors.Is(err, ErrSourceGenerationChanged) {
		t.Fatalf("generation-only Apply error = %v, want ErrSourceGenerationChanged", err)
	}
	fixture.requireRevision(t, orgID, revision)
	var audits, events int
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM audit_events WHERE org_id=$1),
		(SELECT count(*) FROM outbox WHERE org_id=$1)`, orgID).Scan(&audits, &events); err != nil {
		t.Fatal(err)
	}
	if audits != 0 || events != 0 {
		t.Fatalf("stale plans left audit=%d outbox=%d rows", audits, events)
	}
	plan, err = service.Plan(ctx, actor, request)
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := service.Apply(ctx, actor, plan, "dynamic-source-v2-reviewed")
	if err != nil {
		t.Fatalf("fresh dynamic Plan/Apply with source-generation audit metadata: %v", err)
	}
	if outcome.Revision != revision+1 {
		t.Fatalf("fresh dynamic Apply revision = %d, want %d", outcome.Revision, revision+1)
	}
	stored, err := fixture.store.GetPolicy(ctx, orgID, "dynamic-catalog-read")
	if err != nil || stored.ResolutionHash == "" {
		t.Fatalf("fresh dynamic stored Policy = %+v, %v", stored, err)
	}
}

func TestServiceSelfReadSimulationAndEffectivePrivacy(t *testing.T) {
	checker := principalActionChecker{
		"user-a": {ActionIAMRead: true, ActionIAMApply: true, ActionCatalogResourceApply: true},
		"user-b": {ActionIAMSelfRead: true},
	}
	fixture, service, revision := newServiceIntegrationFixture(t, checker)
	ctx := context.Background()
	orgID := fixture.orgs[0]
	if _, err := fixture.database.Pool.Exec(ctx, `INSERT INTO team_memberships(org_id,team_id,user_id) VALUES ($1,$2,'user-b')`, orgID, fixture.teamIDs[orgID]["viewers"]); err != nil {
		t.Fatal(err)
	}
	self := Actor{UserID: "user-b", Source: "integration"}
	bindings, err := service.ListRoleBindings(ctx, self, orgID, PageOptions{Limit: 200})
	if err != nil || len(bindings.RoleBindings) != 1 || bindings.RoleBindings[0].Binding.Name != "default-viewer-viewers" {
		t.Fatalf("self RoleBindings = %+v, %v", bindings, err)
	}
	detail, err := service.GetRoleBinding(ctx, self, orgID, "default-viewer-viewers")
	if err != nil || len(detail.Versions.Versions) != 0 {
		t.Fatalf("self RoleBinding detail leaked history: %+v, %v", detail, err)
	}
	if _, err := service.GetRoleBinding(ctx, self, orgID, "default-admin-org-admins"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other binding self-read error = %v, want non-disclosing ErrNotFound", err)
	}
	if _, err := service.ListPolicies(ctx, self, orgID, PageOptions{}); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("self-read listed full Policies: %v", err)
	}
	if _, err := service.ListRoleBindingVersions(ctx, self, orgID, "default-viewer-viewers", PageOptions{}); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("self-read listed binding history: %v", err)
	}

	organizationIRN, err := NewIRN(orgID, "organization", "org-a")
	if err != nil {
		t.Fatal(err)
	}
	effective, err := service.EffectiveAccess(ctx, self, EffectiveRequest{
		OrgID: orgID, Action: "organization.read", ResourceIRN: organizationIRN.String(), Limit: 10,
	})
	if err != nil || len(effective.Entries) != 1 || !effective.Entries[0].Explanation.Allowed {
		t.Fatalf("own EffectiveAccess = %+v, %v", effective, err)
	}
	chains := effective.Entries[0].Explanation.IdentityAllows
	if len(chains) == 0 || chains[0].Chain.RoleBinding != "default-viewer-viewers" || chains[0].Chain.Role != "viewer" || chains[0].Chain.Policy != "organization-read" {
		t.Fatalf("effective provenance = %+v", chains)
	}
	if _, err := service.EffectiveAccess(ctx, self, EffectiveRequest{OrgID: orgID, SubjectUserID: "user-a"}); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("self-read accessed another user's effective access: %v", err)
	}
	explanation, err := service.Simulate(ctx, self, SimulationRequest{OrgID: orgID, Action: "organization.read", ResourceIRN: organizationIRN.String()})
	if err != nil || !explanation.Allowed || len(explanation.IdentityAllows) == 0 {
		t.Fatalf("own current Simulate = %+v, %v", explanation, err)
	}
	if _, err := service.Simulate(ctx, self, SimulationRequest{OrgID: orgID, SubjectUserID: "user-a", Action: "organization.read", ResourceIRN: organizationIRN.String()}); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("self-read simulated another user: %v", err)
	}

	admin := Actor{UserID: "user-a", Source: "integration"}
	publication := serviceTestResourcePolicy(orgID, "simulation-publication", "catalog.items.publish")
	proposed, err := service.Plan(ctx, admin, PlanRequest{OrgID: orgID, ExpectedRevision: &revision, Bundle: Bundle{ResourcePolicies: []ResourcePolicy{publication}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Simulate(ctx, self, SimulationRequest{OrgID: orgID, Action: "organization.read", ResourceIRN: organizationIRN.String(), Proposed: &proposed}); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("self-read simulated a proposed bundle: %v", err)
	}
	if _, err := service.Simulate(ctx, admin, SimulationRequest{OrgID: orgID, SubjectUserID: "user-b", Action: "organization.read", ResourceIRN: organizationIRN.String(), Proposed: &proposed}); err != nil {
		t.Fatalf("security reader proposed/other-user Simulate: %v", err)
	}
}

func TestServiceDocumentVersionsCloneAndDelete(t *testing.T) {
	fixture, service, revision := newServiceIntegrationFixture(t, integrationActionChecker{})
	ctx := context.Background()
	orgID := fixture.orgs[0]
	actor := Actor{UserID: "user-a", Source: "integration"}
	policy := Policy{
		DocumentMeta: DocumentMeta{OrgID: orgID, Name: "service-catalog-read"},
		Statements:   []Statement{{Sid: "Read", Effect: EffectAllow, Actions: []string{"catalog.items.read"}, Resources: []string{NewWholeTypeIRN(orgID, "catalog_item")}}},
	}
	role := Role{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "service-reader"}, PolicyRefs: []string{policy.Name}}
	binding := RoleBinding{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "service-user-b"}, RoleRef: role.Name, Subjects: []Subject{{Kind: SubjectUser, Name: "user-b"}}}
	publication := serviceTestResourcePolicy(orgID, "service-publication", "catalog.items.publish")
	plan, err := service.Plan(ctx, actor, PlanRequest{OrgID: orgID, ExpectedRevision: &revision, Bundle: Bundle{
		Policies: []Policy{policy}, Roles: []Role{role}, RoleBindings: []RoleBinding{binding}, ResourcePolicies: []ResourcePolicy{publication},
	}})
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := service.Apply(ctx, actor, plan, "document-lifecycle-create")
	if err != nil {
		t.Fatal(err)
	}
	detail, err := service.GetPolicy(ctx, actor, orgID, policy.Name)
	if err != nil || detail.Policy.ActiveVersion != 1 || len(detail.Versions.Versions) != 1 || len(detail.Dependencies) != 1 {
		t.Fatalf("Policy detail = %+v, %v", detail, err)
	}
	page, err := service.ListPolicies(ctx, actor, orgID, PageOptions{Limit: 200})
	if err != nil || !pageContainsPolicy(page, policy.Name) {
		t.Fatalf("Policy list did not contain %s: %+v, %v", policy.Name, page, err)
	}

	policy.Description = "version two"
	updated, err := service.Plan(ctx, actor, PlanRequest{OrgID: orgID, ExpectedRevision: &outcome.Revision, Bundle: Bundle{Policies: []Policy{policy}}})
	if err != nil {
		t.Fatal(err)
	}
	outcome, err = service.Apply(ctx, actor, updated, "document-lifecycle-update")
	if err != nil {
		t.Fatal(err)
	}
	versions, err := service.ListPolicyVersions(ctx, actor, orgID, policy.Name, PageOptions{Limit: 1})
	if err != nil || len(versions.Versions) != 1 || versions.Versions[0].Version != 2 || versions.NextCursor == "" {
		t.Fatalf("Policy version page = %+v, %v", versions, err)
	}
	oldVersion, err := service.GetPolicyVersion(ctx, actor, orgID, policy.Name, 1)
	if err != nil || oldVersion.Policy.Description != "" || oldVersion.Metadata.Version != 1 {
		t.Fatalf("immutable Policy v1 = %+v, %v", oldVersion, err)
	}
	newVersion, err := service.GetPolicyVersion(ctx, actor, orgID, policy.Name, 2)
	if err != nil || newVersion.Policy.Description != "version two" {
		t.Fatalf("immutable Policy v2 = %+v, %v", newVersion, err)
	}

	clonePolicyPlan, err := service.ClonePolicy(ctx, actor, orgID, policy.Name, "cloned-catalog-read", &outcome.Revision)
	if err != nil || clonePolicyPlan.Bundle.Policies[0].Name != "cloned-catalog-read" {
		t.Fatalf("ClonePolicy = %+v, %v", clonePolicyPlan, err)
	}
	outcome, err = service.Apply(ctx, actor, clonePolicyPlan, "document-lifecycle-clone-policy")
	if err != nil {
		t.Fatal(err)
	}
	cloneRolePlan, err := service.CloneRole(ctx, actor, orgID, role.Name, "cloned-reader", &outcome.Revision)
	if err != nil || cloneRolePlan.Bundle.Roles[0].Name != "cloned-reader" {
		t.Fatalf("CloneRole = %+v, %v", cloneRolePlan, err)
	}
	outcome, err = service.Apply(ctx, actor, cloneRolePlan, "document-lifecycle-clone-role")
	if err != nil {
		t.Fatal(err)
	}
	defaultDetail, err := service.GetPolicy(ctx, actor, orgID, "iam-read")
	if err != nil {
		t.Fatal(err)
	}
	defaultDocument := defaultDetail.Policy.Policy
	defaultDocument.Description = "ordinary default mutation"
	if _, err := service.Plan(ctx, actor, PlanRequest{OrgID: orgID, ExpectedRevision: &outcome.Revision, Bundle: Bundle{Policies: []Policy{defaultDocument}}}); !errors.Is(err, ErrDefaultReadOnly) {
		t.Fatalf("ordinary default mutation error = %v, want ErrDefaultReadOnly", err)
	}
	defaultClone, err := service.ClonePolicy(ctx, actor, orgID, "iam-read", "cloned-default-iam-read", &outcome.Revision)
	if err != nil || defaultClone.Bundle.Policies[0].Name != "cloned-default-iam-read" {
		t.Fatalf("default ClonePolicy = %+v, %v", defaultClone, err)
	}
	outcome, err = service.Apply(ctx, actor, defaultClone, "document-lifecycle-clone-default")
	if err != nil {
		t.Fatalf("apply cloned default Policy: %v", err)
	}
	if _, err := service.Plan(ctx, actor, PlanRequest{OrgID: orgID, ExpectedRevision: &outcome.Revision, Deletes: []DocumentRef{{Kind: DocumentPolicy, Name: policy.Name}}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("referenced Policy delete error = %v, want ErrConflict", err)
	}
	if _, err := service.DeleteDocument(ctx, actor, orgID, DocumentRef{Kind: DocumentResourcePolicy, Name: publication.Name}, outcome.Revision, "document-lifecycle-delete-publication"); err != nil {
		t.Fatalf("DeleteDocument ResourcePolicy: %v", err)
	}
	outcome.Revision++
	deletes := []DocumentRef{
		{Kind: DocumentRoleBinding, Name: binding.Name}, {Kind: DocumentRole, Name: role.Name},
		{Kind: DocumentRole, Name: "cloned-reader"}, {Kind: DocumentPolicy, Name: policy.Name},
		{Kind: DocumentPolicy, Name: "cloned-catalog-read"},
	}
	deletion, err := service.Plan(ctx, actor, PlanRequest{OrgID: orgID, ExpectedRevision: &outcome.Revision, Deletes: deletes})
	if err != nil {
		t.Fatalf("coordinated document deletion Plan: %v", err)
	}
	outcome, err = service.Apply(ctx, actor, deletion, "document-lifecycle-delete-all")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.GetPolicy(ctx, actor, orgID, policy.Name); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted Policy get error = %v, want ErrNotFound", err)
	}
	if _, err := service.GetPolicyVersion(ctx, actor, orgID, policy.Name, 1); err != nil {
		t.Fatalf("deleted Policy immutable history was lost: %v", err)
	}
	status, err := service.Reconciliation(ctx, actor, orgID)
	if err != nil || status.DesiredPolicyRevision != outcome.Revision || status.State != ProjectionPending {
		t.Fatalf("Reconciliation = %+v, %v", status, err)
	}
}

func pageContainsPolicy(page PolicyPage, name string) bool {
	for _, policy := range page.Policies {
		if policy.Policy.Name == name {
			return true
		}
	}
	return false
}

func TestServiceResourcePolicyUpdateRequiresReplacedDomainPermissions(t *testing.T) {
	for _, test := range []struct {
		name           string
		initialAction  authz.Action
		incomingAction authz.Action
	}{
		{name: "catalog to template", initialAction: "catalog.items.publish", incomingAction: "templates.templates.publish"},
		{name: "template to catalog", initialAction: "templates.templates.publish", incomingAction: "catalog.items.publish"},
	} {
		t.Run(test.name, func(t *testing.T) {
			incomingPermission := ActionCatalogResourceApply
			if test.incomingAction == "templates.templates.publish" {
				incomingPermission = ActionTemplateResourceApply
			}
			checker := principalActionChecker{
				"user-a": {ActionIAMRead: true, ActionIAMApply: true, ActionCatalogResourceApply: true, ActionTemplateResourceApply: true},
				"user-b": {ActionIAMRead: true, incomingPermission: true},
			}
			fixture, service, revision := newServiceIntegrationFixture(t, checker)
			ctx := context.Background()
			orgID := fixture.orgs[0]
			admin := Actor{UserID: "user-a", Source: "integration"}
			restricted := Actor{UserID: "user-b", Source: "integration"}
			initial := serviceTestResourcePolicy(orgID, "shared-publication", string(test.initialAction))
			initial.Statements = append(initial.Statements, ResourcePolicyStatement{
				Sid: "DenyExisting", Effect: EffectDeny, Action: string(test.initialAction), Resources: append([]string(nil), initial.Statements[0].Resources...),
			})
			created, err := service.Plan(ctx, admin, PlanRequest{OrgID: orgID, ExpectedRevision: &revision, Bundle: Bundle{ResourcePolicies: []ResourcePolicy{initial}}})
			if err != nil {
				t.Fatal(err)
			}
			createdOutcome, err := service.Apply(ctx, admin, created, "create-shared-publication")
			if err != nil {
				t.Fatal(err)
			}
			incoming := serviceTestResourcePolicy(orgID, initial.Name, string(test.incomingAction))
			updateRequest := PlanRequest{OrgID: orgID, ExpectedRevision: &createdOutcome.Revision, Bundle: Bundle{ResourcePolicies: []ResourcePolicy{incoming}}}
			reviewed, err := service.Plan(ctx, admin, updateRequest)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := service.Plan(ctx, restricted, updateRequest); !errors.Is(err, ErrPermissionDenied) {
				t.Errorf("restricted replacement Plan error = %v, want ErrPermissionDenied", err)
			}
			if _, err := service.Apply(ctx, restricted, reviewed, "restricted-replacement-apply"); !errors.Is(err, ErrPermissionDenied) {
				t.Errorf("restricted replacement Apply error = %v, want ErrPermissionDenied", err)
			}
			fixture.requireRevision(t, orgID, createdOutcome.Revision)
			stored, err := fixture.store.GetResourcePolicy(ctx, orgID, initial.Name)
			if err != nil || stored.ActiveVersion != 1 || len(stored.Policy.Statements) != 2 {
				t.Fatalf("restricted replacement changed desired state: %+v, %v", stored, err)
			}
			var audits, events int
			if err := fixture.database.Pool.QueryRow(ctx, `SELECT
				(SELECT count(*) FROM audit_events WHERE org_id=$1),
				(SELECT count(*) FROM outbox WHERE org_id=$1)`, orgID).Scan(&audits, &events); err != nil {
				t.Fatal(err)
			}
			// Initial creation is one aggregate + one document + one projection
			// audit, and one document + one projection outbox event.
			if audits != 3 || events != 2 {
				t.Fatalf("restricted replacement emitted audit=%d outbox=%d events", audits, events)
			}
			outcome, err := service.Apply(ctx, admin, reviewed, "both-domain-replacement-apply")
			if err != nil {
				t.Fatalf("both-domain replacement Apply: %v", err)
			}
			stored, err = fixture.store.GetResourcePolicy(ctx, orgID, initial.Name)
			if err != nil || stored.ActiveVersion != 2 || len(stored.Policy.Statements) != 1 || stored.Policy.Statements[0].Action != string(test.incomingAction) {
				t.Fatalf("both-domain replacement did not create immutable v2: %+v, %v (revision %d)", stored, err, outcome.Revision)
			}
		})
	}
}

func TestServiceDelegatedAuthoringAndCuratorBoundaries(t *testing.T) {
	checker := principalActionChecker{
		"user-a": {ActionIAMRead: true, ActionIAMApply: true, ActionCatalogResourceApply: true, ActionTemplateResourceApply: true},
		"user-b": {ActionIAMRead: true, ActionCatalogResourceApply: true},
	}
	fixture, service, revision := newServiceIntegrationFixture(t, checker)
	service.curator = PlatformCuratorFunc(func(_ context.Context, userID string) (bool, error) { return userID == "curator", nil })
	ctx := context.Background()
	orgID := fixture.orgs[0]
	catalog := serviceTestResourcePolicy(orgID, "catalog-publication", "catalog.items.publish")
	if _, err := service.Plan(ctx, Actor{UserID: "user-b"}, PlanRequest{OrgID: orgID, ExpectedRevision: &revision, Bundle: Bundle{ResourcePolicies: []ResourcePolicy{catalog}}}); err != nil {
		t.Fatalf("same-domain organization ResourcePolicy was denied: %v", err)
	}
	identitySmuggling := PlanRequest{OrgID: orgID, Bundle: Bundle{
		ResourcePolicies: []ResourcePolicy{catalog},
		RoleBindings: []RoleBinding{{
			DocumentMeta: DocumentMeta{OrgID: orgID, Name: "smuggled-admin"}, RoleRef: "admin", Subjects: []Subject{{Kind: SubjectUser, Name: "user-b"}},
		}},
	}}
	if _, err := service.Plan(ctx, Actor{UserID: "user-b"}, identitySmuggling); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("identity-document smuggling error = %v, want ErrPermissionDenied", err)
	}
	templatePolicy := serviceTestResourcePolicy(orgID, "template-publication", "templates.templates.publish")
	if _, err := service.Plan(ctx, Actor{UserID: "user-b"}, PlanRequest{OrgID: orgID, Bundle: Bundle{ResourcePolicies: []ResourcePolicy{templatePolicy}}}); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("cross-domain ResourcePolicy error = %v, want ErrPermissionDenied", err)
	}

	platformPolicy := serviceTestResourcePolicy(orgID, "platform-publication", "catalog.items.publish")
	platformPolicy.Statements[0].Resources = []string{NewWholeTypeIRN(orgID, "catalog_item")}
	if _, err := service.PlanPlatformResourcePolicy(ctx, Actor{UserID: "user-a"}, platformPolicy, &revision); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("tenant admin curator impersonation error = %v, want ErrPermissionDenied", err)
	}
	curator := Actor{UserID: "curator", Source: "integration"}
	platformPlan, err := service.PlanPlatformResourcePolicy(ctx, curator, platformPolicy, &revision)
	if err != nil {
		t.Fatalf("dedicated curator PlanPlatformResourcePolicy: %v", err)
	}
	if _, err := service.Apply(ctx, Actor{UserID: "user-a"}, platformPlan, "tenant-admin-platform-apply"); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("ordinary Apply accepted a platform plan: %v", err)
	}
	outcome, err := service.ApplyPlatformResourcePolicy(ctx, curator, platformPlan, "curator-platform-v1")
	if err != nil {
		t.Fatalf("ApplyPlatformResourcePolicy: %v", err)
	}
	stored, err := fixture.store.GetResourcePolicy(ctx, orgID, platformPolicy.Name)
	if err != nil || stored.Ownership != OwnershipPlatform || stored.ActiveVersion != 1 {
		t.Fatalf("platform ResourcePolicy = %+v, %v", stored, err)
	}
	platformPolicy.Description = "tenant mutation"
	if _, err := service.Plan(ctx, Actor{UserID: "user-a"}, PlanRequest{OrgID: orgID, ExpectedRevision: &outcome.Revision, Bundle: Bundle{ResourcePolicies: []ResourcePolicy{platformPolicy}}}); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("tenant admin updated platform ownership through ordinary path: %v", err)
	}
}

func TestServiceApplyIdempotencyAndStalePlan(t *testing.T) {
	fixture, service, revision := newServiceIntegrationFixture(t, integrationActionChecker{})
	ctx := context.Background()
	orgID := fixture.orgs[0]
	actor := Actor{UserID: "user-a", Source: "integration"}
	plan, err := service.Plan(ctx, actor, PlanRequest{OrgID: orgID, ExpectedRevision: &revision, Bundle: Bundle{RoleBindings: []RoleBinding{{
		DocumentMeta: DocumentMeta{OrgID: orgID, Name: "backup-admin"}, RoleRef: "admin", Subjects: []Subject{{Kind: SubjectUser, Name: "user-b"}},
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := service.Apply(ctx, actor, plan, "same-key")
	if err != nil {
		t.Fatal(err)
	}
	retry, err := service.Apply(ctx, actor, plan, "same-key")
	if err != nil || retry != outcome {
		t.Fatalf("same-key retry = %+v, %v; want %+v", retry, err, outcome)
	}
	_, err = service.Apply(ctx, actor, plan, "different-key")
	if !errors.Is(err, ErrStalePlan) {
		t.Fatalf("stale different-key apply error = %v, want ErrStalePlan", err)
	}

	second, err := service.Plan(ctx, actor, PlanRequest{OrgID: orgID, Bundle: Bundle{RoleBindings: []RoleBinding{{
		DocumentMeta: DocumentMeta{OrgID: orgID, Name: "third-admin"}, RoleRef: "admin", Subjects: []Subject{{Kind: SubjectUser, Name: "user-b"}},
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.Apply(ctx, actor, second, "same-key")
	if !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("conflicting key reuse error = %v, want ErrIdempotencyConflict", err)
	}
	fixture.requireRevision(t, orgID, outcome.Revision)
	var versions, audits, events int
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM iam_role_binding_versions WHERE org_id=$1),
		(SELECT count(*) FROM audit_events WHERE org_id=$1 AND action='iam.apply'),
		(SELECT count(*) FROM outbox WHERE org_id=$1 AND event_type='iam.projection.requested')`, orgID).Scan(&versions, &audits, &events); err != nil {
		t.Fatal(err)
	}
	// Four default binding versions plus the one successful custom version.
	if versions != 5 || audits != 1 || events != 1 {
		t.Fatalf("idempotent writes = versions %d, apply audits %d, projection events %d", versions, audits, events)
	}
}

func TestServiceConcurrentSameBaseApplyAdmitsOne(t *testing.T) {
	fixture, service, revision := newServiceIntegrationFixture(t, integrationActionChecker{})
	ctx := context.Background()
	orgID := fixture.orgs[0]
	actor := Actor{UserID: "user-a", Source: "integration"}
	plans := make([]Plan, 2)
	for index, name := range []string{"backup-admin-a", "backup-admin-b"} {
		plan, err := service.Plan(ctx, actor, PlanRequest{OrgID: orgID, ExpectedRevision: &revision, Bundle: Bundle{RoleBindings: []RoleBinding{{
			DocumentMeta: DocumentMeta{OrgID: orgID, Name: name}, RoleRef: "admin", Subjects: []Subject{{Kind: SubjectUser, Name: "user-b"}},
		}}}})
		if err != nil {
			t.Fatal(err)
		}
		plans[index] = plan
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	for index := range plans {
		go func(index int) {
			<-start
			_, err := service.Apply(ctx, actor, plans[index], fmt.Sprintf("concurrent-%d", index))
			results <- err
		}(index)
	}
	close(start)
	var succeeded, stale int
	for range plans {
		err := <-results
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrStalePlan):
			stale++
		default:
			t.Fatalf("concurrent Apply returned unexpected error: %v", err)
		}
	}
	if succeeded != 1 || stale != 1 {
		t.Fatalf("concurrent results = success %d, stale %d; want one each", succeeded, stale)
	}
	fixture.requireRevision(t, orgID, revision+1)
	var customBindings, projectionEvents int
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM iam_role_bindings WHERE org_id=$1 AND origin='custom'),
		(SELECT count(*) FROM outbox WHERE org_id=$1 AND event_type='iam.projection.requested')`, orgID).Scan(&customBindings, &projectionEvents); err != nil {
		t.Fatal(err)
	}
	if customBindings != 1 || projectionEvents != 1 {
		t.Fatalf("concurrent committed state = bindings %d, events %d", customBindings, projectionEvents)
	}
}

func TestServiceRejectsLastEffectiveAdminPlanBeforeWrites(t *testing.T) {
	fixture, service, revision := newServiceIntegrationFixture(t, integrationActionChecker{})
	ctx := context.Background()
	orgID := fixture.orgs[0]
	actor := Actor{UserID: "user-a", Source: "integration"}
	if _, err := fixture.database.Pool.Exec(ctx, `DELETE FROM team_memberships WHERE org_id=$1`, orgID); err != nil {
		t.Fatal(err)
	}
	binding := RoleBinding{
		DocumentMeta: DocumentMeta{OrgID: orgID, Name: "only-admin"}, RoleRef: "admin",
		Subjects: []Subject{{Kind: SubjectUser, Name: "user-a"}},
	}
	plan, err := service.Plan(ctx, actor, PlanRequest{OrgID: orgID, ExpectedRevision: &revision, Bundle: Bundle{RoleBindings: []RoleBinding{binding}}})
	if err != nil || !plan.Guardrail.Allowed {
		t.Fatalf("direct-admin creation Plan = %+v, %v", plan, err)
	}
	outcome, err := service.Apply(ctx, actor, plan, "create-only-admin")
	if err != nil {
		t.Fatal(err)
	}
	deletion, err := service.Plan(ctx, actor, PlanRequest{OrgID: orgID, ExpectedRevision: &outcome.Revision, Deletes: []DocumentRef{{Kind: DocumentRoleBinding, Name: binding.Name}}})
	if err != nil {
		t.Fatal(err)
	}
	if deletion.Guardrail.Allowed || len(deletion.Guardrail.RetainedAdministrators) != 0 {
		t.Fatalf("last-admin deletion guardrail = %+v, want rejected with no retained admins", deletion.Guardrail)
	}
	_, err = service.Apply(ctx, actor, deletion, "delete-only-admin")
	if !errors.Is(err, ErrLastEffectiveAdmin) {
		t.Fatalf("last-admin Apply error = %v, want ErrLastEffectiveAdmin", err)
	}
	fixture.requireRevision(t, orgID, outcome.Revision)
	stored, err := fixture.store.GetRoleBinding(ctx, orgID, binding.Name)
	if err != nil || !stored.Active {
		t.Fatalf("last-admin binding changed after rejected apply: %+v, %v", stored, err)
	}
	var audits, events int
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM audit_events WHERE org_id=$1 AND action='iam.apply'),
		(SELECT count(*) FROM outbox WHERE org_id=$1 AND event_type='iam.projection.requested')`, orgID).Scan(&audits, &events); err != nil {
		t.Fatal(err)
	}
	if audits != 1 || events != 1 {
		t.Fatalf("rejected last-admin apply emitted events: audits %d, projection events %d", audits, events)
	}
}

func TestServicePlanApplyCommitsReviewedStateAndEvents(t *testing.T) {
	fixture, service, revision := newServiceIntegrationFixture(t, integrationActionChecker{})
	ctx := context.Background()
	orgID := fixture.orgs[0]
	actor := Actor{UserID: "user-a", Source: "integration"}
	plan, err := service.Plan(ctx, actor, PlanRequest{
		OrgID: orgID, ExpectedRevision: &revision,
		Bundle: Bundle{RoleBindings: []RoleBinding{{
			DocumentMeta: DocumentMeta{OrgID: orgID, Name: "backup-admin"}, RoleRef: "admin",
			Subjects: []Subject{{Kind: SubjectUser, Name: "user-b"}},
		}}},
	})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if plan.ExpectedPolicySetRevision != revision || !plan.Guardrail.Allowed || len(plan.DocumentChanges) != 1 {
		t.Fatalf("Plan = %+v", plan)
	}
	outcome, err := service.Apply(ctx, actor, plan, "apply-backup-admin-v1")
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if outcome.Revision != revision+1 || outcome.PlanHash != plan.PlanHash || outcome.ProjectionState != ProjectionPending {
		t.Fatalf("Apply outcome = %+v", outcome)
	}
	stored, err := fixture.store.GetRoleBinding(ctx, orgID, "backup-admin")
	if err != nil || stored.ActiveVersion != 1 || stored.Origin != OriginCustom || !stored.Active {
		t.Fatalf("stored RoleBinding = %+v, %v", stored, err)
	}
	status, err := fixture.store.GetProjectionStatus(ctx, orgID)
	if err != nil {
		t.Fatal(err)
	}
	if status.DesiredPolicyRevision != outcome.Revision || status.AppliedPolicyRevision != 0 ||
		status.DesiredDocumentHash != plan.DocumentHash || status.DesiredSelectorHash != plan.SelectorHash ||
		status.DesiredPublicationHash != plan.PublicationHash || status.State != ProjectionPending {
		t.Fatalf("projection status = %+v", status)
	}
	var auditCount, outboxCount int
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM audit_events WHERE org_id=$1 AND action IN ('iam.apply','iam.role_binding.applied','iam.projection.requested')),
		(SELECT count(*) FROM outbox WHERE org_id=$1 AND event_type IN ('iam.role_binding.applied','iam.projection.requested'))`, orgID).Scan(&auditCount, &outboxCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 3 || outboxCount != 2 {
		t.Fatalf("transactional event counts = audit %d, outbox %d; want 3 and 2", auditCount, outboxCount)
	}
	var payload []byte
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT payload FROM audit_events WHERE org_id=$1 AND action='iam.apply'`, orgID).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var decoded applyEventPayload
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.PlanHash != plan.PlanHash || decoded.Revision != outcome.Revision || decoded.IdempotencyKey != "apply-backup-admin-v1" || decoded.DocumentHash != plan.DocumentHash {
		t.Fatalf("audit payload = %+v", decoded)
	}
	fixture.requireRevision(t, fixture.orgs[1], 0)
	var otherOrgEvents int
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_events WHERE org_id=$1)+(SELECT count(*) FROM outbox WHERE org_id=$1)`, fixture.orgs[1]).Scan(&otherOrgEvents); err != nil {
		t.Fatal(err)
	}
	if otherOrgEvents != 0 {
		t.Fatalf("organization B received %d audit/outbox rows from organization A apply", otherOrgEvents)
	}
}
