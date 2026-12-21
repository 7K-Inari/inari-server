package scaffold

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/anypb"
	"gopkg.in/yaml.v3"

	agentv1 "github.com/7K-Inari/inari-api/gen/go/inari/agent/v1"

	"github.com/7K-Inari/inari-server/internal/orchestrator/gitprovider"
	"github.com/7K-Inari/inari-server/internal/types"
)

// writeScaffoldTemplate materializes a template package with a scaffold
// block (writeFixtureTemplate writes manifests without one).
func writeScaffoldTemplate(t *testing.T, root, name, version, scaffoldYAML string, skeleton map[string]string) {
	t.Helper()
	writeFixtureTemplate(t, root, name, version, skeleton)
	manifest := "name: " + name + "\nversion: " + version + "\nscaffold:\n" + scaffoldYAML
	if err := os.WriteFile(filepath.Join(root, name, "template.yaml"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
}

func testTenant() *TenantContext {
	return &TenantContext{
		Slug: "acme", OrgID: "org:acme", Namespace: "acme",
		GroupPath: "tenant-acme/members", ClusterID: "cluster:dev-1",
	}
}

// stepsFixture builds a run + steps where rendering already completed with
// one rendered file.
func stepsFixture(t *testing.T, values string) (*RunContext, *types.ScaffoldRunStep, *types.ScaffoldRunStep) {
	t.Helper()
	run := testRun()
	run.DisplayName = "payments-api"
	run.Values = json.RawMessage(values)
	rendered, err := json.Marshal(renderResult{Files: []RenderedFile{
		{Path: "k8s/deployment.yaml", Content: "kind: Deployment"},
		{Path: ".github/workflows/ci.yaml", Content: "name: ci"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	rendering := &types.ScaffoldRunStep{RunID: run.ID, Name: "rendering", State: types.ScaffoldStepCompleted, Result: rendered}
	repo := &types.ScaffoldRunStep{RunID: run.ID, Name: "creating-repo", State: types.ScaffoldStepPending, MaxAttempts: 5}
	pipeline := &types.ScaffoldRunStep{RunID: run.ID, Name: "creating-pipeline", State: types.ScaffoldStepPending, MaxAttempts: 5}
	rc := &RunContext{
		Run: run, Tenant: testTenant(), Actor: "dev-1",
		Steps: map[string]*types.ScaffoldRunStep{
			"rendering": rendering, "creating-repo": repo, "creating-pipeline": pipeline,
		},
	}
	return rc, repo, pipeline
}

// countingGit wraps gitprovider.Fake recording EnsureRepo/CommitFiles calls
// and can fail the next CommitFiles (transient error retry tests).
type countingGit struct {
	*gitprovider.Fake
	ensures  int
	commits  int
	failNext bool
}

func (g *countingGit) EnsureRepo(ctx context.Context, repo string) (string, error) {
	g.ensures++
	return g.Fake.EnsureRepo(ctx, repo)
}

func (g *countingGit) CommitFiles(ctx context.Context, repo, branch string, files []gitprovider.File, message string) (*gitprovider.Result, error) {
	g.commits++
	if g.failNext {
		g.failNext = false
		return nil, errors.New("git host 503")
	}
	return g.Fake.CommitFiles(ctx, repo, branch, files, message)
}

// fakeRegistrar captures enqueued commands and can fail the next Enqueue.
type fakeRegistrar struct {
	cmds     []*types.AgentCommand
	failNext bool
}

func (r *fakeRegistrar) Enqueue(_ context.Context, cmd *types.AgentCommand) error {
	if r.failNext {
		r.failNext = false
		return errors.New("queue unavailable")
	}
	r.cmds = append(r.cmds, cmd)
	return nil
}

type testApplicationManifest struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name      string `yaml:"name"`
		Namespace string `yaml:"namespace"`
	} `yaml:"metadata"`
	Spec struct {
		Project string `yaml:"project"`
		Source  struct {
			RepoURL        string `yaml:"repoURL"`
			Path           string `yaml:"path"`
			TargetRevision string `yaml:"targetRevision"`
		} `yaml:"source"`
		Destination struct {
			Server    string `yaml:"server"`
			Namespace string `yaml:"namespace"`
		} `yaml:"destination"`
		SyncPolicy struct {
			Automated struct {
				SelfHeal bool `yaml:"selfHeal"`
				Prune    bool `yaml:"prune"`
			} `yaml:"automated"`
		} `yaml:"syncPolicy"`
	} `yaml:"spec"`
}

func assertPipelineApplication(t *testing.T, raw, appName, project, repoURL, path, branch, namespace string) {
	t.Helper()
	var doc testApplicationManifest
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("decode persisted Application: %v\n%s", err, raw)
	}
	if doc.Kind != "Application" || doc.Metadata.Name != appName || doc.Metadata.Namespace != "argocd" {
		t.Errorf("Application identity = %q/%q/%q", doc.Kind, doc.Metadata.Namespace, doc.Metadata.Name)
	}
	if doc.Spec.Project != project {
		t.Errorf("Application project = %q, want %q", doc.Spec.Project, project)
	}
	if doc.Spec.Source.RepoURL != repoURL || doc.Spec.Source.Path != path || doc.Spec.Source.TargetRevision != branch {
		t.Errorf("Application source = %+v", doc.Spec.Source)
	}
	if doc.Spec.Destination.Server != "https://kubernetes.default.svc" || doc.Spec.Destination.Namespace != namespace {
		t.Errorf("Application destination = %+v", doc.Spec.Destination)
	}
	if !doc.Spec.SyncPolicy.Automated.SelfHeal || !doc.Spec.SyncPolicy.Automated.Prune {
		t.Errorf("Application sync policy = %+v, want selfHeal+prune", doc.Spec.SyncPolicy.Automated)
	}
}

func assertRegisterAppContract(t *testing.T, cmd *types.AgentCommand, appName, project, repoURL, path, branch, namespace string) *agentv1.RegisterArgoCDApp {
	t.Helper()
	var wrapped anypb.Any
	if err := protojson.Unmarshal(cmd.Payload, &wrapped); err != nil {
		t.Fatal(err)
	}
	app := &agentv1.RegisterArgoCDApp{}
	if err := wrapped.UnmarshalTo(app); err != nil {
		t.Fatal(err)
	}
	if app.Name != appName || app.Project != project {
		t.Errorf("app identity = %q/%q", app.Name, app.Project)
	}
	if app.Source.RepoUrl != repoURL || app.Source.Path != path || app.Source.TargetRevision != branch {
		t.Errorf("source = %+v", app.Source)
	}
	if app.DestinationServer != "https://kubernetes.default.svc" || app.DestinationNamespace != namespace {
		t.Errorf("destination = %q/%q", app.DestinationServer, app.DestinationNamespace)
	}
	if app.SyncPolicy == nil || !app.SyncPolicy.Automated || !app.SyncPolicy.SelfHeal || !app.SyncPolicy.Prune {
		t.Errorf("sync policy = %+v, want automated+selfHeal+prune", app.SyncPolicy)
	}
	return app
}

const testScaffoldBlock = `  createRepo:
    defaultBranch: main
  createPipeline:
    provider: github-actions
`

func testEnv(dir string, git GitProvider, reg AppRegistrar) *ExecEnv {
	return &ExecEnv{
		Git: git, GitOrg: "inari-apps", Registrar: reg,
		Templates: &FilePuller{Root: dir},
	}
}

func TestCreatingRepoHappyPath(t *testing.T) {
	dir := t.TempDir()
	writeScaffoldTemplate(t, dir, "go-service", "1.0.0", testScaffoldBlock, map[string]string{"a.txt": "x"})
	rc, repo, _ := stepsFixture(t, `{"name":"payments-api"}`)
	git := &countingGit{Fake: gitprovider.NewFake()}

	done, err := stepCreatingRepo(context.Background(), testEnv(dir, git, nil), rc, repo)
	if err != nil || !done {
		t.Fatalf("done=%v err=%v", done, err)
	}
	var res createRepoResult
	if err := json.Unmarshal(repo.Result, &res); err != nil {
		t.Fatalf("step result: %v", err)
	}
	if res.RepoName != "inari-apps/acme-payments-api" {
		t.Fatalf("repoName = %q", res.RepoName)
	}
	if res.RepoURL == "" || res.CommitSHA == "" || res.Branch != "main" {
		t.Fatalf("result = %+v", res)
	}
	files := git.Files(res.RepoName, "main")
	if len(files) != 2 || files["k8s/deployment.yaml"] != "kind: Deployment" {
		t.Fatalf("committed files = %v", files)
	}
	var outputs map[string]any
	if err := json.Unmarshal(rc.Run.Outputs, &outputs); err != nil || outputs["repoUrl"] != res.RepoURL {
		t.Fatalf("outputs = %s (%v)", rc.Run.Outputs, err)
	}
}

func TestCreatingRepoIdempotentReentry(t *testing.T) {
	rc, repo, _ := stepsFixture(t, `{"name":"payments-api"}`)
	repo.Result = json.RawMessage(`{"repoName":"inari-apps/acme-payments-api","repoUrl":"https://fake.git/x.git","branch":"main","commitSha":"abc"}`)
	git := &countingGit{Fake: gitprovider.NewFake()}

	done, err := stepCreatingRepo(context.Background(), &ExecEnv{Git: git, GitOrg: "inari-apps"}, rc, repo)
	if err != nil || !done {
		t.Fatalf("done=%v err=%v", done, err)
	}
	if git.ensures != 0 || git.commits != 0 {
		t.Fatalf("re-entry hit git: ensures=%d commits=%d", git.ensures, git.commits)
	}
}

func TestCreatingRepoTransientErrorRetry(t *testing.T) {
	dir := t.TempDir()
	writeScaffoldTemplate(t, dir, "go-service", "1.0.0", testScaffoldBlock, map[string]string{"a.txt": "x"})
	rc, repo, _ := stepsFixture(t, `{"name":"payments-api"}`)
	git := &countingGit{Fake: gitprovider.NewFake(), failNext: true}
	env := testEnv(dir, git, nil)

	if _, err := stepCreatingRepo(context.Background(), env, rc, repo); err == nil {
		t.Fatal("first attempt must surface the transient error")
	}
	if len(repo.Result) != 0 {
		t.Fatalf("failed attempt wrote a result: %s", repo.Result)
	}
	done, err := stepCreatingRepo(context.Background(), env, rc, repo)
	if err != nil || !done {
		t.Fatalf("retry: done=%v err=%v", done, err)
	}
	var res createRepoResult
	if err := json.Unmarshal(repo.Result, &res); err != nil || res.RepoURL == "" {
		t.Fatalf("retry result = %s (%v)", repo.Result, err)
	}
}

func TestCreatingRepoGuards(t *testing.T) {
	dir := t.TempDir()
	writeScaffoldTemplate(t, dir, "go-service", "1.0.0", testScaffoldBlock, map[string]string{"a.txt": "x"})
	rc, repo, _ := stepsFixture(t, `{"name":"payments-api"}`)

	if _, err := stepCreatingRepo(context.Background(), testEnv(dir, nil, nil), rc, repo); err == nil {
		t.Fatal("nil git must fail")
	}
	env := testEnv(dir, gitprovider.NewFake(), nil)
	env.GitOrg = ""
	if _, err := stepCreatingRepo(context.Background(), env, rc, repo); err == nil {
		t.Fatal("empty git org must fail")
	}
	bare := &RunContext{Run: rc.Run, Steps: map[string]*types.ScaffoldRunStep{}, Tenant: rc.Tenant}
	if _, err := stepCreatingRepo(context.Background(), testEnv(dir, gitprovider.NewFake(), nil), bare, repo); err == nil {
		t.Fatal("missing rendering result must fail")
	}
}

func TestComponentNameFallbackAndSanitization(t *testing.T) {
	cases := []struct {
		name        string
		values      string
		displayName string
		want        string
		wantErr     bool
	}{
		{name: "values.name wins", values: `{"name":"Payments API","serviceName":"other"}`, displayName: "disp", want: "payments-api"},
		{name: "serviceName fallback", values: `{"serviceName":"Orders.API"}`, displayName: "disp", want: "orders-api"},
		{name: "empty name falls through", values: `{"name":""}`, displayName: "My Comp!", want: "my-comp"},
		{name: "display name fallback", values: `{}`, displayName: "Widget", want: "widget"},
		{name: "non-string name ignored", values: `{"name":42}`, displayName: "widget", want: "widget"},
		{name: "unslugifiable name errors", values: `{"name":"!!!"}`, wantErr: true},
		{name: "no name anywhere errors", values: `{}`, wantErr: true},
		{name: "invalid values json falls back", values: `{`, displayName: "widget", want: "widget"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			run := testRun()
			run.DisplayName = tc.displayName
			run.Values = json.RawMessage(tc.values)
			got, err := componentName(&RunContext{Run: run})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("want error, got %q", got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %q err %v, want %q", got, err, tc.want)
			}
		})
	}
}

func TestComponentNamespaceClamp(t *testing.T) {
	long40 := strings.Repeat("a", 40)
	cases := []struct {
		name      string
		slug      string
		component string
		want      string
	}{
		{name: "short stays", slug: "acme", component: "payments-api", want: "acme--payments-api"},
		{name: "exactly 63 stays", slug: strings.Repeat("a", 21), component: long40, want: strings.Repeat("a", 21) + "--" + long40},
		{name: "long component truncated to 63", slug: long40, component: long40,
			want: long40 + "--" + strings.Repeat("a", 21)},
		{name: "trailing dash trimmed", slug: "acme", component: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-c",
			want: "acme--" + strings.Repeat("b", 57)},
		{name: "slug alone overflows", slug: strings.Repeat("a", 70) + "-", component: "x",
			want: strings.Repeat("a", 63)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := componentNamespace(tc.slug, tc.component)
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			if len(got) > maxNamespaceLen {
				t.Fatalf("namespace %q exceeds %d chars", got, maxNamespaceLen)
			}
			if strings.HasSuffix(got, "-") {
				t.Fatalf("namespace %q ends on a dash (not DNS-1123)", got)
			}
		})
	}
}

func TestCreatingRepoManifestNameOverride(t *testing.T) {
	dir := t.TempDir()
	writeScaffoldTemplate(t, dir, "go-service", "1.0.0",
		"  createRepo:\n    name: custom-repo\n    defaultBranch: trunk\n", map[string]string{"a.txt": "x"})
	rc, repo, _ := stepsFixture(t, `{"name":"payments-api"}`)
	git := &countingGit{Fake: gitprovider.NewFake()}

	done, err := stepCreatingRepo(context.Background(), testEnv(dir, git, nil), rc, repo)
	if err != nil || !done {
		t.Fatalf("done=%v err=%v", done, err)
	}
	var res createRepoResult
	if err := json.Unmarshal(repo.Result, &res); err != nil {
		t.Fatal(err)
	}
	if res.RepoName != "inari-apps/custom-repo" || res.Branch != "trunk" {
		t.Fatalf("result = %+v", res)
	}
	if files := git.Files(res.RepoName, "trunk"); len(files) != 2 {
		t.Fatalf("committed files on trunk = %v", files)
	}
}

func TestCreatingRepoRejectsUnsafeManifestName(t *testing.T) {
	for _, bad := range []string{"..", ".", "a/b", "/abs", `a\b`} {
		dir := t.TempDir()
		writeScaffoldTemplate(t, dir, "go-service", "1.0.0",
			"  createRepo:\n    name: "+bad+"\n", map[string]string{"a.txt": "x"})
		rc, repo, _ := stepsFixture(t, `{"name":"payments-api"}`)
		git := &countingGit{Fake: gitprovider.NewFake()}

		if _, err := stepCreatingRepo(context.Background(), testEnv(dir, git, nil), rc, repo); err == nil {
			t.Fatalf("createRepo.name %q must fail", bad)
		}
		if git.ensures != 0 {
			t.Fatalf("createRepo.name %q hit git before validation", bad)
		}
	}
}

func TestCreatingPipelineHappyPath(t *testing.T) {
	dir := t.TempDir()
	writeScaffoldTemplate(t, dir, "go-service", "1.0.0", testScaffoldBlock, map[string]string{"a.txt": "x"})
	rc, repo, pipeline := stepsFixture(t, `{"name":"payments-api"}`)
	repo.State = types.ScaffoldStepCompleted
	repo.Result = json.RawMessage(`{"repoName":"inari-apps/acme-payments-api","repoUrl":"https://fake.git/inari-apps/acme-payments-api.git","branch":"main","commitSha":"abc"}`)
	reg := &fakeRegistrar{}

	done, err := stepCreatingPipeline(context.Background(), testEnv(dir, gitprovider.NewFake(), reg), rc, pipeline)
	if err != nil || !done {
		t.Fatalf("done=%v err=%v", done, err)
	}
	if len(reg.cmds) != 1 {
		t.Fatalf("enqueued %d commands, want 1", len(reg.cmds))
	}
	cmd := reg.cmds[0]
	if cmd.ID != "register-argocd-app:"+rc.Run.ID || cmd.ClusterID != "cluster:dev-1" {
		t.Fatalf("command = %+v", cmd)
	}
	app := assertRegisterAppContract(t, cmd, "inari-payments-api", "default", "https://fake.git/inari-apps/acme-payments-api.git", "k8s", "main", "acme--payments-api")
	if app.CommandId != rc.Run.ID {
		t.Fatalf("command ID = %q, want %q", app.CommandId, rc.Run.ID)
	}
	var res createPipelineResult
	if err := json.Unmarshal(pipeline.Result, &res); err != nil {
		t.Fatal(err)
	}
	if res.ApplicationName != "inari-payments-api" || res.PipelineURL != "https://fake.git/inari-apps/acme-payments-api/actions" {
		t.Fatalf("result = %+v", res)
	}
	assertPipelineApplication(t, res.Application, "inari-payments-api", "default", "https://fake.git/inari-apps/acme-payments-api.git", "k8s", "main", "acme--payments-api")
	var outputs map[string]any
	if err := json.Unmarshal(rc.Run.Outputs, &outputs); err != nil || outputs["pipelineUrl"] != res.PipelineURL {
		t.Fatalf("outputs = %s (%v)", rc.Run.Outputs, err)
	}
}

func TestCreatingPipelineManifestOverrides(t *testing.T) {
	const scaffoldBlock = `  createRepo:
    defaultBranch: main
  createPipeline:
    provider: github-actions
    path: deploy/component
    project: tenant-components
`
	dir := t.TempDir()
	writeScaffoldTemplate(t, dir, "go-service", "1.0.0", scaffoldBlock, map[string]string{"a.txt": "x"})
	rc, repo, pipeline := stepsFixture(t, `{"name":"payments-api"}`)
	repo.State = types.ScaffoldStepCompleted
	repo.Result = json.RawMessage(`{"repoName":"inari-apps/custom","repoUrl":"https://fake.git/inari-apps/custom.git","branch":"trunk","commitSha":"abc"}`)
	reg := &fakeRegistrar{}

	done, err := stepCreatingPipeline(context.Background(), testEnv(dir, gitprovider.NewFake(), reg), rc, pipeline)
	if err != nil || !done || len(reg.cmds) != 1 {
		t.Fatalf("done=%v err=%v commands=%d", done, err, len(reg.cmds))
	}
	assertRegisterAppContract(t, reg.cmds[0], "inari-payments-api", "tenant-components", "https://fake.git/inari-apps/custom.git", "deploy/component", "trunk", "acme--payments-api")
	var res createPipelineResult
	if err := json.Unmarshal(pipeline.Result, &res); err != nil {
		t.Fatal(err)
	}
	assertPipelineApplication(t, res.Application, "inari-payments-api", "tenant-components", "https://fake.git/inari-apps/custom.git", "deploy/component", "trunk", "acme--payments-api")
}

func TestCreatingPipelineIdempotentReentry(t *testing.T) {
	rc, _, pipeline := stepsFixture(t, `{"name":"payments-api"}`)
	pipeline.Result = json.RawMessage(`{"applicationName":"inari-payments-api","pipelineUrl":"https://x/actions","clusterId":"cluster:dev-1"}`)
	reg := &fakeRegistrar{}

	done, err := stepCreatingPipeline(context.Background(), &ExecEnv{Registrar: reg}, rc, pipeline)
	if err != nil || !done {
		t.Fatalf("done=%v err=%v", done, err)
	}
	if len(reg.cmds) != 0 {
		t.Fatalf("re-entry enqueued: %v", reg.cmds)
	}
}

func TestCreatingPipelineTransientErrorRetry(t *testing.T) {
	dir := t.TempDir()
	writeScaffoldTemplate(t, dir, "go-service", "1.0.0", testScaffoldBlock, map[string]string{"a.txt": "x"})
	rc, repo, pipeline := stepsFixture(t, `{"name":"payments-api"}`)
	repo.State = types.ScaffoldStepCompleted
	repo.Result = json.RawMessage(`{"repoName":"r","repoUrl":"https://fake.git/r.git","branch":"main","commitSha":"abc"}`)
	reg := &fakeRegistrar{failNext: true}
	env := testEnv(dir, gitprovider.NewFake(), reg)

	if _, err := stepCreatingPipeline(context.Background(), env, rc, pipeline); err == nil {
		t.Fatal("first attempt must surface the transient error")
	}
	done, err := stepCreatingPipeline(context.Background(), env, rc, pipeline)
	if err != nil || !done || len(reg.cmds) != 1 {
		t.Fatalf("retry: done=%v err=%v cmds=%d", done, err, len(reg.cmds))
	}
}

func TestCreatingPipelineGuards(t *testing.T) {
	rc, repo, pipeline := stepsFixture(t, `{"name":"payments-api"}`)
	repo.State = types.ScaffoldStepCompleted
	repo.Result = json.RawMessage(`{"repoName":"r","repoUrl":"https://fake.git/r.git","branch":"main"}`)
	dir := t.TempDir()

	// Unsupported pipeline provider.
	writeScaffoldTemplate(t, dir, "go-service", "1.0.0", "  createPipeline:\n    provider: gitlab-ci\n", map[string]string{"a.txt": "x"})
	if _, err := stepCreatingPipeline(context.Background(), testEnv(dir, gitprovider.NewFake(), &fakeRegistrar{}), rc, pipeline); err == nil ||
		!strings.Contains(err.Error(), "pipeline provider") {
		t.Fatalf("unsupported provider err = %v", err)
	}

	// No cluster in the tenant context.
	writeScaffoldTemplate(t, dir, "go-service", "1.0.0", testScaffoldBlock, map[string]string{"a.txt": "x"})
	noCluster := *testTenant()
	noCluster.ClusterID = ""
	bare := &RunContext{Run: rc.Run, Steps: rc.Steps, Tenant: &noCluster}
	if _, err := stepCreatingPipeline(context.Background(), testEnv(dir, gitprovider.NewFake(), &fakeRegistrar{}), bare, pipeline); err == nil ||
		!strings.Contains(err.Error(), "cluster") {
		t.Fatalf("no cluster err = %v", err)
	}
}
