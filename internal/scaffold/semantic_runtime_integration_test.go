//go:build integration

package scaffold

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/cache"
	"github.com/7K-Inari/inari-server/internal/capabilities"
	"github.com/7K-Inari/inari-server/internal/catalog"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/7K-Inari/inari-server/internal/types"
)

func TestSemanticRuntimeRunStructurePublicationRetractionAndReaping(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	orgID := "org:org-a"
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES ($1,'org-a','A','kc-org-a')`, orgID); err != nil {
		t.Fatal(err)
	}
	var legacyRole string
	if err := database.Pool.QueryRow(ctx, `INSERT INTO roles(org_id,name,display_name) VALUES ($1,'legacy','Legacy') RETURNING id`, orgID).Scan(&legacyRole); err != nil {
		t.Fatal(err)
	}
	teams := map[string]string{}
	for _, team := range []string{"org-admins", "platform-team", "developers", "viewers"} {
		var id string
		if err := database.Pool.QueryRow(ctx, `INSERT INTO teams(org_id,name,role_id,keycloak_group_path) VALUES ($1,$2,$3,$4) RETURNING id`, orgID, team, legacyRole, "/org-a/"+team).Scan(&id); err != nil {
			t.Fatal(err)
		}
		teams[team] = id
	}
	for _, userID := range []string{"user-a", "user-b"} {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO users(id) VALUES ($1)`, userID); err != nil {
			t.Fatal(err)
		}
		if _, err := database.Pool.Exec(ctx, `INSERT INTO organization_members(org_id,user_id) VALUES ($1,$2)`, orgID, userID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO team_memberships(org_id,team_id,user_id) VALUES ($1,$2,'user-b')`, orgID, teams["developers"]); err != nil {
		t.Fatal(err)
	}
	iamStore := iam.NewStore(database)
	resolver, err := iam.NewSQLResourceResolver(database.Pool, iam.DefaultResolverLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := iamStore.SeedDefaultsAtomic(ctx, orgID, resolver); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO catalog_items(id,source,name,snapshot_present) VALUES('template/global','template','go-service',TRUE);
		INSERT INTO catalog_item_versions(item_id,version,payload) VALUES('template/global','1.0.0','{}')`); err != nil {
		t.Fatal(err)
	}
	organizationIRN, err := iam.NewIRN(orgID, "organization", "org-a")
	if err != nil {
		t.Fatal(err)
	}
	revision := func() int64 {
		var value int64
		if err := database.Pool.QueryRow(ctx, `SELECT revision FROM iam_policy_sets WHERE org_id=$1`, orgID).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	bundle := iam.Bundle{
		Policies: []iam.Policy{{DocumentMeta: iam.DocumentMeta{OrgID: orgID, Name: "direct-template-consume"}, Statements: []iam.Statement{
			{Sid: "Organization", Effect: iam.EffectAllow, Actions: []string{"organization.read"}, Resources: []string{organizationIRN.String()}},
			{Sid: "Templates", Effect: iam.EffectAllow, Actions: []string{"templates.templates.read", "templates.runs.create"}, Resources: []string{iam.NewWholeTypeIRN(orgID, "template")}},
			{Sid: "Runs", Effect: iam.EffectAllow, Actions: []string{"templates.runs.read", "templates.runs.cancel", "templates.runs.retry"}, Resources: []string{iam.NewWholeTypeIRN(orgID, "scaffold_run")}},
		}}},
		Roles:        []iam.Role{{DocumentMeta: iam.DocumentMeta{OrgID: orgID, Name: "direct-template-role"}, PolicyRefs: []string{"direct-template-consume"}}},
		RoleBindings: []iam.RoleBinding{{DocumentMeta: iam.DocumentMeta{OrgID: orgID, Name: "direct-template-binding"}, RoleRef: "direct-template-role", Subjects: []iam.Subject{{Kind: iam.SubjectUser, Name: "user-a"}}}},
	}
	if _, err := iamStore.ApplyBundle(ctx, bundle, iam.ApplyOptions{ExpectedRevision: revision(), Actor: "scaffold-semantic-test", Resolver: resolver}); err != nil {
		t.Fatal(err)
	}
	platformPublication := iam.ResourcePolicy{DocumentMeta: iam.DocumentMeta{OrgID: orgID, Name: "platform-template-publication"}, Statements: []iam.ResourcePolicyStatement{{
		Sid: "Publish", Effect: iam.EffectAllow, Action: "templates.templates.publish", Resources: []string{iam.NewWholeTypeIRN(orgID, "template")},
	}}}
	if _, err := iamStore.ApplyPlatformResourcePolicy(ctx, platformPublication, iam.ApplyOptions{ExpectedRevision: revision(), Actor: "curator", Resolver: resolver}); err != nil {
		t.Fatal(err)
	}

	endpoint, err := testutil.SharedOpenFGA(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	if !strings.HasPrefix(endpoint, "http://") && !strings.HasPrefix(endpoint, "https://") {
		endpoint = "http://" + endpoint
	}
	storeName := fmt.Sprintf("scaffold-semantic-%d", time.Now().UnixNano())
	fga, err := authz.NewOpenFGAStoreV2(ctx, endpoint, storeName)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := iam.NewProjectionOpenFGAReader(ctx, endpoint, storeName)
	if err != nil {
		t.Fatal(err)
	}
	backend := cache.NewMemory(10000)
	writer, err := iam.NewScopedProjectionWriter(authz.NewInvalidatingStore(fga, backend, "memory"))
	if err != nil {
		t.Fatal(err)
	}
	compiler, err := iam.NewCompiler(iam.DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	projector, err := iam.NewProjector(database, compiler, writer, reader, iam.DefaultProjectionOptions())
	if err != nil {
		t.Fatal(err)
	}
	storeResolver, err := authz.NewOrganizationStoreResolver(fga)
	if err != nil {
		t.Fatal(err)
	}
	semantic, err := authz.NewDirectSemanticAuthorizer(storeResolver)
	if err != nil {
		t.Fatal(err)
	}
	publication, err := catalog.NewOpenFGAPublicationChecker(fga)
	if err != nil {
		t.Fatal(err)
	}
	legacyCatalog := catalog.NewService(database, catalog.NewStore(), nil, audit.NewStore(), nil)
	semanticCatalog, err := catalog.NewSemanticService(legacyCatalog, capabilities.NewStore(), semantic, publication)
	if err != nil {
		t.Fatal(err)
	}
	base := NewService(database, NewStore(), audit.NewStore(), legacyCatalog, Config{}, nil)
	service, err := NewSemanticService(base, semanticCatalog, semantic)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := projector.ReconcileOrganization(ctx, orgID); err != nil {
		t.Fatal(err)
	}
	team := authz.Subject{OrgID: authz.OrgID(orgID), UserID: "user-b"}
	direct := authz.Subject{OrgID: authz.OrgID(orgID), UserID: "user-a"}
	templates, err := service.ListTemplates(ctx, team, orgID, types.CatalogListOptions{Limit: 50})
	if err != nil || len(templates.Templates) != 1 {
		t.Fatalf("team template list = %+v, %v", templates, err)
	}
	run, _, _, err := service.CreateRun(ctx, team, orgID, "template/global", "", "", json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.authorizeRun(ctx, direct, orgID, run.ID, "templates.runs.read"); !errors.Is(err, ErrRunNotFound) {
		t.Fatalf("unprojected structural run error = %v, want ErrRunNotFound", err)
	}
	if _, err := projector.ReconcileOrganization(ctx, orgID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := service.GetRun(ctx, direct, orgID, run.ID); err != nil {
		t.Fatalf("direct-user projected run read: %v", err)
	}
	if _, _, err := service.GetRun(ctx, team, orgID, run.ID); err != nil {
		t.Fatalf("team projected run read: %v", err)
	}
	if err := service.CancelRun(ctx, team, orgID, run.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE scaffold_runs SET phase='failed' WHERE id=$1`, run.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := service.RetryRun(ctx, team, orgID, run.ID); err != nil {
		t.Fatal(err)
	}

	deniedPublication := platformPublication
	deniedPublication.Statements = append([]iam.ResourcePolicyStatement(nil), platformPublication.Statements...)
	deniedPublication.Statements[0].Effect = iam.EffectDeny
	if _, err := iamStore.ApplyPlatformResourcePolicy(ctx, deniedPublication, iam.ApplyOptions{ExpectedRevision: revision(), Actor: "curator", Resolver: resolver}); err != nil {
		t.Fatal(err)
	}
	if _, err := projector.ReconcileOrganization(ctx, orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := semanticCatalog.GetTemplateItem(ctx, direct, orgID, "template/global", "templates.templates.read"); !errors.Is(err, catalog.ErrItemNotFound) {
		t.Fatalf("template after platform publication retraction = %v, want ErrItemNotFound", err)
	}
	if _, _, err := service.GetRun(ctx, direct, orgID, run.ID); err != nil {
		t.Fatalf("template publication retraction rewrote structural run access: %v", err)
	}

	if _, err := database.Pool.Exec(ctx, `UPDATE scaffold_runs SET phase='completed',updated_at=now()-interval '2 hours' WHERE id=$1`, run.ID); err != nil {
		t.Fatal(err)
	}
	if err := database.WithTx(ctx, func(tx pgx.Tx) error {
		deleted, err := base.store.DeleteTerminalRuns(ctx, tx, time.Now().Add(time.Hour))
		if err == nil && deleted != 1 {
			t.Fatalf("reaped rows = %d, want 1", deleted)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.authorizeRun(ctx, direct, orgID, run.ID, "templates.runs.read"); !errors.Is(err, ErrRunNotFound) {
		t.Fatalf("reaped row authorized before projection cleanup: %v", err)
	}
	runRef, err := semanticRunRef(orgID, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	runObject, _ := runRef.OpenFGAObject()
	organizationObject := "organization:org-a"
	present, err := fga.Check(ctx, organizationObject, authz.RelationParent, runObject)
	if err != nil || !present {
		t.Fatalf("test precondition: structural parent before reaped event = %t, %v", present, err)
	}
	handler, err := iam.NewReprojectionHandler(projector, iam.ReprojectionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(types.ScaffoldRunPayload{OrgID: orgID, RunID: run.ID, Phase: string(types.ScaffoldPhaseCompleted)})
	if err != nil {
		t.Fatal(err)
	}
	if err := handler.Handle(ctx, &types.OutboxEvent{OrgID: orgID, EventType: types.EventScaffoldRunReaped, Payload: payload}); err != nil {
		t.Fatal(err)
	}
	present, err = fga.Check(ctx, organizationObject, authz.RelationParent, runObject)
	if err != nil || present {
		t.Fatalf("structural parent after reaped event = %t, %v; want retracted", present, err)
	}
}
