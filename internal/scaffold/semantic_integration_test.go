//go:build integration

package scaffold

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/capabilities"
	"github.com/7K-Inari/inari-server/internal/catalog"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/7K-Inari/inari-server/internal/types"
)

type scaffoldSemanticAuthorizer struct {
	check   func(authz.CheckRequest) (bool, error)
	batch   func(authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error)
	checks  []authz.CheckRequest
	batches []authz.BatchCheckRequest
}

func (a *scaffoldSemanticAuthorizer) Check(_ context.Context, request authz.CheckRequest) (bool, error) {
	a.checks = append(a.checks, request)
	if a.check == nil {
		return false, nil
	}
	return a.check(request)
}

func (a *scaffoldSemanticAuthorizer) BatchCheck(_ context.Context, request authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
	a.batches = append(a.batches, request)
	if a.batch == nil {
		return nil, nil
	}
	return a.batch(request)
}

type scaffoldPublicationChecker struct {
	published func(parent, resource authz.ResourceRef) (bool, error)
}

func (c *scaffoldPublicationChecker) Published(_ context.Context, parent, resource authz.ResourceRef) (bool, error) {
	if c.published == nil {
		return false, nil
	}
	return c.published(parent, resource)
}

func TestSemanticTemplateAndRunAuthorizationBeforeMutationAndReaping(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES ('org:a','a','A','kc-a');
		INSERT INTO catalog_items(id,source,name,display_name,snapshot_present) VALUES ('template/global','template','go-service','Go service',TRUE);
		INSERT INTO catalog_item_versions(item_id,version,payload) VALUES ('template/global','1.0.0','{}')`); err != nil {
		t.Fatal(err)
	}
	allowed := map[authz.Action]bool{
		"organization.read": true, "templates.templates.read": true, "templates.runs.create": true,
		"templates.runs.read": true, "templates.runs.cancel": true, "templates.runs.retry": true,
	}
	authorizer := &scaffoldSemanticAuthorizer{}
	var cancelCheckErr error
	authorizer.check = func(request authz.CheckRequest) (bool, error) {
		if request.Action == "templates.runs.cancel" && cancelCheckErr != nil {
			return false, cancelCheckErr
		}
		return allowed[request.Action], nil
	}
	authorizer.batch = func(request authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
		decisions := make([]authz.BatchCheckDecision, len(request.Candidates))
		for i, candidate := range request.Candidates {
			decisions[i] = authz.BatchCheckDecision{Resource: candidate, Allowed: allowed[request.Action]}
		}
		return decisions, nil
	}
	publication := &scaffoldPublicationChecker{published: func(_, _ authz.ResourceRef) (bool, error) { return true, nil }}
	legacyCatalog := catalog.NewService(database, catalog.NewStore(), nil, audit.NewStore(), nil)
	semanticCatalog, err := catalog.NewSemanticService(legacyCatalog, capabilities.NewStore(), authorizer, publication)
	if err != nil {
		t.Fatal(err)
	}
	base := NewService(database, NewStore(), audit.NewStore(), legacyCatalog, Config{}, nil)
	service, err := NewSemanticService(base, semanticCatalog, authorizer)
	if err != nil {
		t.Fatal(err)
	}
	subject := authz.Subject{OrgID: "org:a", UserID: "user-a"}
	templates, err := service.ListTemplates(ctx, subject, "org:a", types.CatalogListOptions{Limit: 50})
	if err != nil || len(templates.Templates) != 1 || templates.Templates[0].Version != "1.0.0" {
		t.Fatalf("ListTemplates = %+v, %v", templates, err)
	}
	detail, err := service.GetTemplate(ctx, subject, "org:a", "template/global")
	if err != nil || detail.Version != "1.0.0" {
		t.Fatalf("GetTemplate = %+v, %v", detail, err)
	}
	run, steps, existed, err := service.CreateRun(ctx, subject, "org:a", "template/global", "", "", json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if existed || !strings.HasPrefix(run.ID, "run:") || len(steps) == 0 {
		t.Fatalf("created run = %+v, existed=%t, steps=%d", run, existed, len(steps))
	}
	wantTemplate, err := iam.ProjectionResourceRef("org:a", "template", "template/global", iam.OwnershipPlatform)
	if err != nil {
		t.Fatal(err)
	}
	var createChecked bool
	for _, request := range authorizer.checks {
		if request.Action == "templates.runs.create" {
			createChecked = true
			if request.Resource != wantTemplate || request.Subject != subject {
				t.Fatalf("template create request = %+v, want projected template", request)
			}
		}
	}
	if !createChecked {
		t.Fatal("run creation did not check the projected template")
	}

	got, gotSteps, err := service.GetRun(ctx, subject, "org:a", run.ID)
	if err != nil || got.ID != run.ID || len(gotSteps) != len(steps) {
		t.Fatalf("GetRun = %+v, %d steps, %v", got, len(gotSteps), err)
	}
	wantRun := authz.ResourceRef{OrgID: "org:a", Kind: "scaffold_run", ID: strings.TrimPrefix(run.ID, "run:")}
	var runChecked bool
	for _, request := range authorizer.checks {
		if request.Action == "templates.runs.read" && request.Resource == wantRun {
			runChecked = true
		}
	}
	if !runChecked {
		t.Fatalf("structural run ref was not checked: %+v", authorizer.checks)
	}

	cancelCheckErr = errors.New("semantic backend unavailable")
	if err := service.CancelRun(ctx, subject, "org:a", run.ID); !errors.Is(err, cancelCheckErr) {
		t.Fatalf("cancel backend error = %v, want propagated failure", err)
	}
	fresh, err := base.store.GetRun(ctx, database.Pool, "org:a", run.ID)
	if err != nil || fresh.CancelledAt != nil {
		t.Fatalf("backend-failed cancel mutated run: %+v, %v", fresh, err)
	}
	cancelCheckErr = nil

	allowed["templates.runs.cancel"] = false
	if err := service.CancelRun(ctx, subject, "org:a", run.ID); !errors.Is(err, ErrRunNotFound) {
		t.Fatalf("denied cancel error = %v, want ErrRunNotFound", err)
	}
	fresh, err = base.store.GetRun(ctx, database.Pool, "org:a", run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.CancelledAt != nil {
		t.Fatal("denied cancel mutated cancelled_at")
	}
	beforeCrossOrgChecks := len(authorizer.checks)
	if _, _, err := service.GetRun(ctx, authz.Subject{OrgID: "org:b", UserID: "user-a"}, "org:b", run.ID); !errors.Is(err, ErrRunNotFound) {
		t.Fatalf("cross-org run error = %v, want ErrRunNotFound", err)
	}
	for _, request := range authorizer.checks[beforeCrossOrgChecks:] {
		if request.Resource.Kind == "scaffold_run" {
			t.Fatalf("cross-org missing run reached structural Check: %+v", request)
		}
	}

	allowed["templates.runs.cancel"] = true
	if err := service.CancelRun(ctx, subject, "org:a", run.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE scaffold_runs SET phase='failed' WHERE id=$1`, run.ID); err != nil {
		t.Fatal(err)
	}
	allowed["templates.runs.retry"] = false
	if _, _, err := service.RetryRun(ctx, subject, "org:a", run.ID); !errors.Is(err, ErrRunNotFound) {
		t.Fatalf("denied retry error = %v, want ErrRunNotFound", err)
	}
	fresh, err = base.store.GetRun(ctx, database.Pool, "org:a", run.ID)
	if err != nil || fresh.Phase != types.ScaffoldPhaseFailed {
		t.Fatalf("denied retry mutated phase to %s, %v", fresh.Phase, err)
	}
	allowed["templates.runs.retry"] = true
	if _, _, err := service.RetryRun(ctx, subject, "org:a", run.ID); err != nil {
		t.Fatal(err)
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
	beforeReapedChecks := len(authorizer.checks)
	if _, _, err := service.GetRun(ctx, subject, "org:a", run.ID); !errors.Is(err, ErrRunNotFound) {
		t.Fatalf("reaped run error = %v, want ErrRunNotFound", err)
	}
	for _, request := range authorizer.checks[beforeReapedChecks:] {
		if request.Resource.Kind == "scaffold_run" {
			t.Fatalf("reaped run authorized from stale state: %+v", request)
		}
	}

	allowed["templates.runs.create"] = false
	if _, _, _, err := service.CreateRun(ctx, subject, "org:a", "template/global", "", "", json.RawMessage(`{}`)); !errors.Is(err, ErrTemplateNotFound) {
		t.Fatalf("denied template create error = %v, want ErrTemplateNotFound", err)
	}
	var runs int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM scaffold_runs`).Scan(&runs); err != nil {
		t.Fatal(err)
	}
	if runs != 0 {
		t.Fatalf("denied create or reaping left %d runs, want 0", runs)
	}
}
