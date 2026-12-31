//go:build integration

// Canonical UI-contract tests for the inari-ui templates wizard. These pin the
// generated RunView envelope consumed by src/api/templates.ts.
package scaffold

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/orchestrator/gitprovider"
	"github.com/7K-Inari/inari-server/internal/types"
)

func decodeRun(t *testing.T, body string) runView {
	t.Helper()
	var env struct {
		Schema string  `json:"$schema"`
		Run    runView `json:"run"`
	}
	dec := json.NewDecoder(strings.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		t.Fatalf("run envelope must match the canonical RunView shape exactly: %v\n%s", err, body)
	}
	return env.Run
}

func TestCanonicalScaffoldRunContract(t *testing.T) {
	f := newITFixture(t)

	code, body := f.req(t, http.MethodPost, "/api/v1/tenants/acme/templates/template:go-service/runs", "good",
		`{"displayName":"payments-api","values":{"name":"payments-api","replicas":2}}`)
	if code != http.StatusCreated {
		t.Fatalf("want 201, got %d: %s", code, body)
	}
	run := decodeRun(t, body)
	if run.ID == "" || run.TemplateID != "template:go-service" || run.TemplateName != "go-service" ||
		run.DisplayName != "payments-api" || run.Phase != "pending" || run.CreatedAt.IsZero() {
		t.Fatalf("create contract mismatch: %+v", run)
	}
	if len(run.Outputs) != 0 && string(run.Outputs) != "null" && string(run.Outputs) != "{}" {
		t.Fatalf("fresh run outputs must be empty: %s", run.Outputs)
	}

	code, body = f.req(t, http.MethodPost, "/api/v1/tenants/acme/templates/template:go-service/runs", "good",
		`{"displayName":"payments-api","values":{"name":"payments-api","replicas":2}}`)
	if code != http.StatusOK {
		t.Fatalf("want 200 on replay, got %d: %s", code, body)
	}
	if replay := decodeRun(t, body); replay.ID != run.ID {
		t.Fatalf("replay must return the same run id: %+v", replay)
	}

	code, body = f.req(t, http.MethodGet, "/api/v1/tenants/acme/scaffold-runs/"+run.ID, "good", "")
	if code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", code, body)
	}
	if polled := decodeRun(t, body); polled.ID != run.ID || polled.Phase != "pending" {
		t.Fatalf("poll contract mismatch: %+v", polled)
	}

	if code, _ := f.req(t, http.MethodGet, "/api/v1/tenants/acme/scaffold-runs/run:nope", "good", ""); code != http.StatusNotFound {
		t.Fatalf("want 404 for unknown run, got %d", code)
	}
	if code, _ := f.req(t, http.MethodGet, "/api/v1/tenants/other/scaffold-runs/"+run.ID, "other", ""); code != http.StatusNotFound {
		t.Fatalf("want 404 for foreign run, got %d", code)
	}
	if code, _ := f.req(t, http.MethodPost, "/api/v1/tenants/acme/templates/template:nope/runs", "good",
		`{"displayName":"x","values":{"name":"payments-api"}}`); code != http.StatusNotFound {
		t.Fatalf("want 404 for unknown template, got %d", code)
	}

	before := countRuns(t, f)
	code, body = f.req(t, http.MethodPost, "/api/v1/tenants/acme/templates/template:go-service/runs", "good",
		`{"displayName":"bad","values":{"name":"x","bogus":1}}`)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("want 422, got %d: %s", code, body)
	}
	if countRuns(t, f) != before {
		t.Fatalf("422 must not create a run row")
	}

	if code, _ := f.req(t, http.MethodGet, "/api/v1/tenants/acme/scaffold-runs/"+run.ID, "other", ""); code != http.StatusForbidden {
		t.Fatalf("want 403 for non-member, got %d", code)
	}
	f.az.deny[authz.RelationDeploymentsCreate] = true
	if code, _ := f.req(t, http.MethodPost, "/api/v1/tenants/acme/templates/template:go-service/runs", "good",
		`{"displayName":"orders-api","values":{"name":"orders-api"}}`); code != http.StatusForbidden {
		t.Fatalf("want 403 when developer denied, got %d", code)
	}
	if code, _ := f.req(t, http.MethodGet, "/api/v1/tenants/acme/scaffold-runs/"+run.ID, "good", ""); code != http.StatusOK {
		t.Fatalf("want 200 for viewer read, got %d", code)
	}
	f.az.deny[authz.RelationDeploymentsCreate] = false
}

func countRuns(t *testing.T, f *itFixture) int {
	t.Helper()
	var n int
	if err := f.db.Pool.QueryRow(context.Background(), `SELECT count(*) FROM scaffold_runs`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestCanonicalFullRunContract(t *testing.T) {
	f := newITFixture(t)
	ctx := context.Background()
	dir := t.TempDir()
	writeFixtureTemplate(t, dir, "go-service", "1.0.0", map[string]string{
		"deploy/app.yaml.tmpl": "name: {{ .Values.name }}\nns: {{ .Tenant.Namespace }}\n",
	})
	git := gitprovider.NewFake()
	reg := &fakeRegistrar{}
	up := &fakeUpserter{}
	rbac := &fakeRBACBinder{}
	f.svc.WithExecEnv(&ExecEnv{
		Git: git, GitOrg: "acme-platform", Registrar: reg, Upsert: up, RBAC: rbac, Access: rbac,
		Templates: &FilePuller{Root: dir}, Tenants: itResolver(),
	})

	code, body := f.req(t, http.MethodGet, "/api/v1/tenants/acme/templates", "good", "")
	if code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", code, body)
	}
	var list struct {
		Schema    string `json:"$schema"`
		Templates []struct {
			ID             string   `json:"id"`
			Name           string   `json:"name"`
			DisplayName    string   `json:"displayName"`
			Description    string   `json:"description"`
			Tags           []string `json:"tags"`
			Version        string   `json:"version"`
			PackageVersion string   `json:"packageVersion"`
			Kind           string   `json:"kind"`
		} `json:"templates"`
	}
	dec := json.NewDecoder(strings.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&list); err != nil {
		t.Fatalf("template list must match TemplateSummary exactly: %v\n%s", err, body)
	}
	if len(list.Templates) != 1 || list.Templates[0].ID != "template:go-service" {
		t.Fatalf("unexpected list: %s", body)
	}
	if list.Templates[0].PackageVersion != "1.0.0" {
		t.Fatalf("packageVersion = %q, want 1.0.0", list.Templates[0].PackageVersion)
	}

	code, body = f.req(t, http.MethodGet, "/api/v1/tenants/acme/templates/template:go-service", "good", "")
	if code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", code, body)
	}
	var detail struct {
		Template struct {
			ID       string          `json:"id"`
			Schema   json.RawMessage `json:"schema"`
			UISchema json.RawMessage `json:"uiSchema"`
		} `json:"template"`
	}
	if err := json.Unmarshal([]byte(body), &detail); err != nil {
		t.Fatal(err)
	}
	var schemaObj, uiObj map[string]any
	if json.Unmarshal(detail.Template.Schema, &schemaObj) != nil || len(schemaObj) == 0 {
		t.Fatalf("schema must be a JSON object for RJSF: %s", detail.Template.Schema)
	}
	if json.Unmarshal(detail.Template.UISchema, &uiObj) != nil || len(uiObj) == 0 {
		t.Fatalf("uiSchema must be a JSON object for RJSF: %s", detail.Template.UISchema)
	}

	code, body = f.req(t, http.MethodPost, "/api/v1/tenants/acme/templates/template:go-service/runs", "good",
		`{"displayName":"payments-api","values":{"name":"payments-api"}}`)
	if code != http.StatusCreated {
		t.Fatalf("want 201, got %d: %s", code, body)
	}
	run := decodeRun(t, body)
	for range 10 {
		f.svc.reconcileOnce(ctx, time.Millisecond)
		current, _, err := f.svc.GetRun(ctx, "org:acme", run.ID)
		if err != nil {
			t.Fatal(err)
		}
		if current.Phase == types.ScaffoldPhaseCompleted || current.Phase == types.ScaffoldPhaseFailed {
			break
		}
	}

	code, body = f.req(t, http.MethodGet, "/api/v1/tenants/acme/scaffold-runs/"+run.ID, "good", "")
	if code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", code, body)
	}
	done := decodeRun(t, body)
	if done.Phase != "completed" {
		t.Fatalf("phase = %q, want completed (error=%q)", done.Phase, done.Error)
	}
	if done.Error != "" {
		t.Fatalf("successful run must have no error, got %q", done.Error)
	}
	var outputs map[string]any
	if err := json.Unmarshal(done.Outputs, &outputs); err != nil {
		t.Fatalf("outputs must be an object: %v; body = %s", err, done.Outputs)
	}
	repoURL, _ := outputs["repoUrl"].(string)
	if !strings.Contains(repoURL, "acme-payments-api") {
		t.Fatalf("repoUrl missing: %+v", outputs)
	}
	pipelineURL, _ := outputs["pipelineUrl"].(string)
	if pipelineURL == "" {
		t.Fatalf("pipelineUrl missing: %+v", outputs)
	}
	if outputs["catalogItemId"] != "component:acme--payments-api" {
		t.Fatalf("catalogItemId missing: %+v", outputs)
	}
}
