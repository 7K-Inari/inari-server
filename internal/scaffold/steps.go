// The git + pipeline phase steps (M8.W4, plan §5.2 steps 2-3):
// creating-repo turns the rendering step's rendered tree into the
// component's git repository; creating-pipeline registers the component's
// ArgoCD Application through the agent pull model (the CI file itself is
// part of the skeleton commit). Both steps are idempotent: a persisted
// step result short-circuits re-entry (crash between git write and step
// persist simply retries the external call; git writes are safe to redo).
package scaffold

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/anypb"

	agentv1 "github.com/7K-Inari/inari-api/gen/go/inari/agent/v1"

	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/orchestrator/gitprovider"
	gitgithub "github.com/7K-Inari/inari-server/internal/orchestrator/gitprovider/github"
	"github.com/7K-Inari/inari-server/internal/renderer"
	"github.com/7K-Inari/inari-server/internal/types"
)

// ErrGitConnectionRequired fails a user-scoped template run when the
// initiating user has no connected git identity and the tenant's
// userTemplateFallback policy is block (the default): the HTTP layer maps
// it to a typed 409 carrying the connect-account deep link (M8.W6).
type ErrGitConnectionRequired struct {
	OrgSlug    string
	Provider   string
	ConnectURL string
}

func (e *ErrGitConnectionRequired) Error() string {
	return fmt.Sprintf("scaffold: template requires a connected %s git identity; connect one at %s", e.Provider, e.ConnectURL)
}

// connectURL is the usergit authorize deep link for one org/provider (the
// 302 flow entry point in internal/usergit/http.go).
func connectURL(orgSlug, provider string) string {
	return fmt.Sprintf("/api/v1/tenants/%s/git-connections/%s/authorize", orgSlug, provider)
}

// classifyUserGitErr reports whether err is a "user has no usable git
// connection" condition (no connection row, or a resolver that cannot
// impersonate users) — the only cases the tenant fallback policy may
// route. Anything else (e.g. a revoked token mid-flight) is a hard error:
// the user must reconnect; there is no silent platform replacement.
func classifyUserGitErr(err error) (reason, provider string, ok bool) {
	var noConn *gitgithub.ErrNoConnection
	if errors.As(err, &noConn) {
		provider = noConn.Provider
		if provider == "" {
			provider = "github"
		}
		return "no_connection", provider, true
	}
	if errors.Is(err, gitprovider.ErrUserModelUnsupported) {
		return "user_model_unsupported", "github", true
	}
	return "", "", false
}

// gitProviderFor selects the git backend for the run by template scope
// (M8.W6): platform scope (the default) always uses the platform app
// (env.Git — PerRepo); user scope resolves the initiating user's connected
// git identity via env.UserGit. When the user has no connection the
// tenant's userTemplateFallback policy decides: block (default) fails with
// ErrGitConnectionRequired; platform_app routes through the platform app
// and fires the OnGitFallback audit hook exactly once per run.
func gitProviderFor(ctx context.Context, env *ExecEnv, rc *RunContext, m *TemplateManifest) (git GitProvider, authModel, connID, connLogin string, err error) {
	if m.Scaffold.scope() != ScopeUser {
		return env.Git, string(gitprovider.AuthModelPlatform), "", "", nil
	}
	var provider gitprovider.Provider
	var info *gitprovider.AuthInfo
	var rerr error
	if env.UserGit == nil {
		rerr = gitprovider.ErrUserModelUnsupported
	} else {
		provider, info, rerr = env.UserGit.ForUser(ctx, rc.Run.OrgID, rc.Run.CreatedBy)
	}
	if rerr == nil {
		return provider, string(info.Model), info.ConnectionID, info.ProviderLogin, nil
	}
	reason, providerName, ok := classifyUserGitErr(rerr)
	if !ok {
		return nil, "", "", "", fmt.Errorf("scaffold: resolve user git identity: %w", rerr)
	}
	fallback := ""
	if env.GitConfigs != nil {
		cfg, cerr := env.GitConfigs.GitConfigForOrg(ctx, rc.Run.OrgID)
		if cerr != nil {
			return nil, "", "", "", fmt.Errorf("scaffold: resolve tenant git config: %w", cerr)
		}
		if cfg != nil {
			fallback = cfg.UserTemplateFallback
		}
	}
	if fallback != "platform_app" {
		slug := ""
		if rc.Tenant != nil {
			slug = rc.Tenant.Slug
		}
		if err := mergeOutputs(rc, "errorCode", "git_connection_required"); err != nil {
			return nil, "", "", "", err
		}
		if err := mergeOutputs(rc, "connectUrl", connectURL(slug, providerName)); err != nil {
			return nil, "", "", "", err
		}
		return nil, "", "", "", &ErrGitConnectionRequired{
			OrgSlug: slug, Provider: providerName, ConnectURL: connectURL(slug, providerName),
		}
	}
	// platform_app: route through the platform app — never silently: audit
	// the fallback, then mark the run. Audit first: run.Outputs persist
	// with the failed-step transition, so a marker set before a failed
	// audit TX would make a retry skip the audit record entirely (a silent
	// platform replacement). A retry after a later failure may record the
	// audit twice — far less harmful than losing it.
	if outputValue(rc.Run.Outputs, "gitFallback") != "platform_app" {
		if env.OnGitFallback != nil {
			if err := env.OnGitFallback(ctx, rc, GitFallback{UserSub: rc.Run.CreatedBy, Reason: reason}); err != nil {
				return nil, "", "", "", err
			}
		}
		if err := mergeOutputs(rc, "gitFallback", "platform_app"); err != nil {
			return nil, "", "", "", err
		}
	}
	return env.Git, "platform_fallback", "", "", nil
}

// createRepoResult is the shape persisted in scaffold_run_steps.result for
// the creating-repo step; creating-pipeline consumes it for the
// Application source.
type createRepoResult struct {
	RepoName  string `json:"repoName"`
	RepoURL   string `json:"repoUrl"`
	Branch    string `json:"branch"`
	CommitSHA string `json:"commitSha"`
}

// createPipelineResult is the shape persisted for the creating-pipeline
// step. The rendered Application manifest is kept for debugging/audit.
type createPipelineResult struct {
	ApplicationName string `json:"applicationName"`
	PipelineURL     string `json:"pipelineUrl"`
	ClusterID       string `json:"clusterId"`
	Application     string `json:"application"`
}

// registerCatalogResult is the shape persisted for the registering-catalog
// step; its presence (with catalogItemId) short-circuits re-entry.
type registerCatalogResult struct {
	CatalogItemID string `json:"catalogItemId"`
	RepoURL       string `json:"repoUrl"`
}

// componentMaintainersTeam is the tenant team (Keycloak group
// tenant-<slug>/<team>) that owns the scaffolded component (plan §6).
func componentMaintainersTeam(component string) string {
	return component + "-maintainers"
}

// componentCatalogPlan maps a scaffold run onto the catalog component
// record (Source=platform): item ID "component:<org-slug>--<component>"
// (double dash, same unambiguous decomposition as componentNamespace — a
// single dash would let org "acme"+component "payments-api" collide with
// org "acme-payments"+component "api", a cross-tenant upsert), the owning
// org on the item (the ModelV2 projector derives its parent relationship),
// and a version payload carrying the
// tenant labels + repo attribution. Pure — kept separate from
// stepRegisteringCatalog so tests assert the mapping without seams.
func componentCatalogPlan(rc *RunContext, component, repoURL string) (*types.CatalogItem, *types.CatalogItemVersion, error) {
	itemID := "component:" + rc.Tenant.Slug + "--" + component
	payload, err := json.Marshal(map[string]any{
		"orgId":      rc.Tenant.OrgID,
		"orgSlug":    rc.Tenant.Slug,
		"component":  component,
		"repoUrl":    repoURL,
		"owningTeam": componentMaintainersTeam(component),
		"template":   rc.Run.TemplateItemID,
		"runId":      rc.Run.ID,
	})
	if err != nil {
		return nil, nil, err
	}
	item := &types.CatalogItem{
		ID:          itemID,
		Source:      types.CatalogSourcePlatform,
		Name:        component,
		DisplayName: rc.Run.DisplayName,
		Description: fmt.Sprintf("Scaffolded from template %s %s (run %s)", rc.Run.TemplateItemID, rc.Run.TemplateVersion, rc.Run.ID),
		OrgID:       rc.Tenant.OrgID,
	}
	version := &types.CatalogItemVersion{
		ItemID:  itemID,
		Version: "0.1.0",
		Channel: "stable",
		Payload: payload,
	}
	return item, version, nil
}

// stepRegisteringCatalog upserts the scaffolded component's catalog record
// (plan §5.2 step 4). Idempotent: the upsert is a natural upsert and a
// persisted result with catalogItemId skips the call entirely.
func stepRegisteringCatalog(ctx context.Context, env *ExecEnv, rc *RunContext, step *types.ScaffoldRunStep) (bool, error) {
	var prev registerCatalogResult
	if len(step.Result) > 0 {
		if err := json.Unmarshal(step.Result, &prev); err == nil && prev.CatalogItemID != "" {
			return true, nil
		}
	}
	if env == nil || env.Upsert == nil {
		return false, errors.New("scaffold: no catalog upserter configured")
	}
	if rc.Tenant == nil || rc.Tenant.Slug == "" {
		return false, errors.New("scaffold: tenant context required for catalog registration")
	}
	repoStep := rc.Steps["creating-repo"]
	var repo createRepoResult
	if repoStep == nil || len(repoStep.Result) == 0 ||
		json.Unmarshal(repoStep.Result, &repo) != nil || repo.RepoURL == "" {
		return false, errors.New("scaffold: creating-repo step result missing")
	}
	component, err := componentName(rc)
	if err != nil {
		return false, err
	}
	item, version, err := componentCatalogPlan(rc, component, repo.RepoURL)
	if err != nil {
		return false, err
	}
	if err := env.Upsert.UpsertItem(ctx, item, version); err != nil {
		return false, fmt.Errorf("scaffold: register catalog item %s: %w", item.ID, err)
	}
	raw, err := json.Marshal(registerCatalogResult{CatalogItemID: item.ID, RepoURL: repo.RepoURL})
	if err != nil {
		return false, err
	}
	step.Result = raw
	if err := mergeOutputs(rc, "catalogItemId", item.ID); err != nil {
		return false, err
	}
	return true, nil
}

// componentNamespace is the tenant-scoped k8s namespace every scaffolded
// component deploys into (plan §6): <org-slug>--<component-name>. Both
// inputs are already DNS-safe slugs. Namespaces are DNS-1123 labels (max
// 63 chars): the component segment is truncated to fit, so a long slug +
// component can't produce a namespace ArgoCD would reject at apply time.
// Ownership attribution is unaffected — the catalog item ID and labels
// carry the full untruncated names.
const maxNamespaceLen = 63

func componentNamespace(slug, component string) string {
	ns := slug + "--" + component
	if len(ns) <= maxNamespaceLen {
		return ns
	}
	keep := maxNamespaceLen - len(slug) - 2
	if keep < 1 {
		// Pathological: the org slug alone fills the label.
		return strings.TrimRight(slug[:maxNamespaceLen], "-")
	}
	return slug + "--" + strings.TrimRight(component[:keep], "-")
}

// componentSlug allows letters, digits and dashes (k8s/DNS-safe repo and
// app names).
var componentSlug = regexp.MustCompile(`[^a-z0-9-]+`)

// gitOrgSegment matches a single git organization/owner name (GitHub rules:
// alphanumerics and single hyphens, no leading/trailing hyphen). Used to
// validate the gitops-repo wizard's gitOrg override before it is
// interpolated into the repo slug.
var gitOrgSegment = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$`)

// validGitBranch enforces the core git refname rules for the wizard's
// baseBranch override: no "..", no control/space/~^:?*[\] characters, no
// leading/trailing slash or dot, no ".git"/".lock" suffix tricks.
func validGitBranch(b string) bool {
	if b == "" || len(b) > 100 {
		return false
	}
	if strings.Contains(b, "..") || strings.ContainsAny(b, " \t\n~^:?*[\\]") {
		return false
	}
	if strings.HasPrefix(b, "/") || strings.HasPrefix(b, ".") ||
		strings.HasSuffix(b, "/") || strings.HasSuffix(b, ".") ||
		strings.HasSuffix(b, ".lock") {
		return false
	}
	return true
}

// componentName derives the component slug from the wizard values
// (name/serviceName) falling back to the run display name.
func componentName(rc *RunContext) (string, error) {
	name := ""
	var values map[string]any
	if len(rc.Run.Values) > 0 {
		_ = json.Unmarshal(rc.Run.Values, &values)
	}
	for _, key := range []string{"name", "serviceName"} {
		if v, ok := values[key].(string); ok && v != "" {
			name = v
			break
		}
	}
	if name == "" {
		name = rc.Run.DisplayName
	}
	slug := componentSlug.ReplaceAllString(strings.ToLower(name), "-")
	slug = strings.Trim(slug, "-")
	if slug == "" {
		return "", fmt.Errorf("scaffold: cannot derive a component name from values/display name %q", name)
	}
	return slug, nil
}

// templatePackage re-reads the run's exact admitted artifact. Later steps
// must use the same source-qualified resolver as rendering: a catalog ID such
// as e2e/go-service is not a filesystem-safe name and cannot use the legacy
// last-synced name lookup after a server pod has been replaced.
func templatePackage(ctx context.Context, env *ExecEnv, rc *RunContext) (*TemplatePackage, error) {
	if env == nil || env.Templates == nil {
		return nil, errors.New("scaffold: no template source configured")
	}
	return templatePackageForRun(ctx, env, rc.Run)
}

// manifestParam reads one string param from a manifest scaffold block
// (scaffold.<phase>.<key>), falling back to def when absent.
func manifestParam(m *TemplateManifest, phase, key, def string) string {
	if m.Scaffold == nil {
		return def
	}
	if v, ok := m.Scaffold.Phases[phase][key].(string); ok && v != "" {
		return v
	}
	return def
}

// mergeOutputs sets one key in the run's outputs object (the Service
// persists run.Outputs with the step transition).
func mergeOutputs(rc *RunContext, key string, value any) error {
	var outputs map[string]any
	if len(rc.Run.Outputs) > 0 {
		_ = json.Unmarshal(rc.Run.Outputs, &outputs)
	}
	if outputs == nil {
		outputs = map[string]any{}
	}
	outputs[key] = value
	raw, err := json.Marshal(outputs)
	if err != nil {
		return err
	}
	rc.Run.Outputs = raw
	return nil
}

// gitTargetFor resolves the repo's owning git org + fallback branch for
// the run's tenant (M8.W6): the tenant's scaffold_git_org override beats
// the platform-wide GitOrg; the tenant's baseBranch is the fallback when
// the manifest doesn't pin createRepo.defaultBranch.
func gitTargetFor(ctx context.Context, env *ExecEnv, rc *RunContext) (gitOrg, tenantBaseBranch string, err error) {
	gitOrg = env.GitOrg
	if env.GitConfigs != nil {
		cfg, err := env.GitConfigs.GitConfigForOrg(ctx, rc.Run.OrgID)
		if err != nil {
			return "", "", fmt.Errorf("scaffold: resolve tenant git config: %w", err)
		}
		if cfg != nil {
			if cfg.ScaffoldGitOrg != "" {
				gitOrg = cfg.ScaffoldGitOrg
			}
			tenantBaseBranch = cfg.BaseBranch
		}
	}
	if gitOrg == "" {
		return "", "", errors.New("scaffold: no git org configured (INARI_SCAFFOLD_GIT_ORG)")
	}
	return gitOrg, tenantBaseBranch, nil
}

// repoSegmentForRun resolves the repo name segment for the run's template
// kind: gitops-repo runs take the wizard's repoName verbatim (Feature B);
// component runs use the manifest's createRepo.name or the default
// <tenant-slug>-<component>.
func repoSegmentForRun(rc *RunContext, m *TemplateManifest, component string) (string, error) {
	if m.kind() == KindGitOpsRepo {
		values, err := gitopsValues(rc)
		if err != nil {
			return "", err
		}
		return values.RepoName, nil
	}
	return manifestParam(m, "createRepo", "name", rc.Tenant.Slug+"-"+component), nil
}

// stepCreatingRepo creates the component repository under the platform git
// org (<GitOrg>/<tenant-slug>-<component>, overridable per-tenant via
// TenantGitConfig.scaffold_git_org and via the manifest's createRepo.name)
// and commits the rendered skeleton tree. For kind: gitops-repo the repo
// is named by values.repoName and the wizard's gitOrg/baseBranch override
// the tenant/env defaults (Feature B). Idempotent: a step result with
// repoUrl skips EnsureRepo/CommitFiles entirely.
func stepCreatingRepo(ctx context.Context, env *ExecEnv, rc *RunContext, step *types.ScaffoldRunStep) (bool, error) {
	var prev createRepoResult
	if len(step.Result) > 0 {
		if err := json.Unmarshal(step.Result, &prev); err == nil && prev.RepoURL != "" {
			return true, nil
		}
	}
	if env == nil || env.Git == nil {
		return false, errors.New("scaffold: no git provider configured")
	}
	if rc.Tenant == nil || rc.Tenant.Slug == "" {
		return false, errors.New("scaffold: tenant context required for repo naming")
	}
	gitOrg, tenantBaseBranch, err := gitTargetFor(ctx, env, rc)
	if err != nil {
		return false, err
	}
	rendering := rc.Steps["rendering"]
	var rendered renderResult
	if rendering == nil || len(rendering.Result) == 0 ||
		json.Unmarshal(rendering.Result, &rendered) != nil || len(rendered.Files) == 0 {
		return false, errors.New("scaffold: rendering step result missing")
	}
	pkg, err := templatePackage(ctx, env, rc)
	if err != nil {
		return false, err
	}
	// componentName is only needed for component-kind naming; gitops-repo
	// names come from values.repoName.
	component := ""
	if pkg.Manifest.kind() == KindComponent {
		component, err = componentName(rc)
		if err != nil {
			return false, err
		}
	}
	// Branch precedence: manifest defaultBranch → tenant baseBranch → main.
	branch := manifestParam(&pkg.Manifest, "createRepo", "defaultBranch", "")
	if branch == "" {
		branch = tenantBaseBranch
	}
	if branch == "" {
		branch = "main"
	}
	segment, err := repoSegmentForRun(rc, &pkg.Manifest, component)
	if err != nil {
		return false, err
	}
	if segment != filepath.Base(segment) || segment == "." || segment == ".." || strings.Contains(segment, `\`) {
		return false, fmt.Errorf("scaffold: invalid createRepo.name %q", segment)
	}
	// Feature B: the gitops-repo wizard's explicit gitOrg/baseBranch win
	// over the tenant/env defaults. gitOrg is user input interpolated into
	// the repo slug — validate it as a single safe owner segment (the schema
	// pattern is the first line; this is the step-level defense).
	if pkg.Manifest.kind() == KindGitOpsRepo {
		if values, err := gitopsValues(rc); err == nil {
			if values.GitOrg != "" {
				if !gitOrgSegment.MatchString(values.GitOrg) {
					return false, fmt.Errorf("scaffold: invalid gitOrg %q (want a single git organization name)", values.GitOrg)
				}
				gitOrg = values.GitOrg
			}
			if values.BaseBranch != "" {
				if !validGitBranch(values.BaseBranch) {
					return false, fmt.Errorf("scaffold: invalid baseBranch %q (not a valid git branch name)", values.BaseBranch)
				}
				branch = values.BaseBranch
			}
		}
	}
	repo := gitOrg + "/" + segment
	git, authModel, connID, connLogin, err := gitProviderFor(ctx, env, rc, &pkg.Manifest)
	if err != nil {
		return false, err
	}
	cloneURL, err := git.EnsureRepo(ctx, repo)
	if err != nil {
		return false, fmt.Errorf("scaffold: ensure repo %s: %w", repo, err)
	}
	files := make([]gitprovider.File, 0, len(rendered.Files))
	for _, f := range rendered.Files {
		files = append(files, gitprovider.File{Path: f.Path, Content: []byte(f.Content)})
	}
	subject := component
	if subject == "" {
		subject = segment
	}
	res, err := git.CommitFiles(ctx, repo, branch, files, fmt.Sprintf("scaffold: initial %s skeleton", subject))
	if err != nil {
		return false, fmt.Errorf("scaffold: commit skeleton to %s: %w", repo, err)
	}
	if err := mergeOutputs(rc, "authModel", authModel); err != nil {
		return false, err
	}
	if connID != "" {
		if err := mergeOutputs(rc, "gitConnectionId", connID); err != nil {
			return false, err
		}
	}
	if connLogin != "" {
		if err := mergeOutputs(rc, "gitProviderLogin", connLogin); err != nil {
			return false, err
		}
	}
	raw, err := json.Marshal(createRepoResult{RepoName: repo, RepoURL: cloneURL, Branch: branch, CommitSHA: res.CommitSHA})
	if err != nil {
		return false, err
	}
	step.Result = raw
	if err := mergeOutputs(rc, "repoUrl", cloneURL); err != nil {
		return false, err
	}
	return true, nil
}

// PipelineKind is a CI/pipeline variant selected by the manifest's
// createPipeline.provider (M8.W6 plumbing, parent plan §8): the CI file
// itself ships in the skeleton commit, so a kind only owns the
// provider-specific output conventions. github-actions is the only
// implemented kind; new providers register here without touching the step.
type PipelineKind interface {
	// PipelineURL is the user-facing pipeline URL surfaced in run outputs.
	PipelineURL(repoURL string) string
}

// githubActionsKind is the GitHub Actions pipeline variant.
type githubActionsKind struct{}

// PipelineURL implements PipelineKind.
func (githubActionsKind) PipelineURL(repoURL string) string {
	return strings.TrimSuffix(repoURL, ".git") + "/actions"
}

// pipelineKinds is the provider registry (createPipeline.provider → kind).
var pipelineKinds = map[string]PipelineKind{
	"github-actions": githubActionsKind{},
}

// stepCreatingPipeline registers the component's ArgoCD Application with
// the tenant cluster's agent (pull model — the CI file itself ships in the
// skeleton commit). Only the github-actions pipeline kind is supported in
// this slice. Idempotent: a step result with applicationName skips the
// enqueue; the command ID is the run ID so agent-side dedup makes a retry
// safe anyway.
func stepCreatingPipeline(ctx context.Context, env *ExecEnv, rc *RunContext, step *types.ScaffoldRunStep) (bool, error) {
	var prev createPipelineResult
	if len(step.Result) > 0 {
		if err := json.Unmarshal(step.Result, &prev); err == nil && prev.ApplicationName != "" {
			return true, nil
		}
	}
	if env == nil || env.Registrar == nil {
		return false, errors.New("scaffold: no app registrar configured")
	}
	if rc.Tenant == nil {
		return false, errors.New("scaffold: tenant context required")
	}
	if rc.Tenant.ClusterID == "" {
		return false, errors.New("scaffold: no cluster registered for tenant")
	}
	repoStep := rc.Steps["creating-repo"]
	var repo createRepoResult
	if repoStep == nil || len(repoStep.Result) == 0 ||
		json.Unmarshal(repoStep.Result, &repo) != nil || repo.RepoURL == "" {
		return false, errors.New("scaffold: creating-repo step result missing")
	}
	component, err := componentName(rc)
	if err != nil {
		return false, err
	}
	pkg, err := templatePackage(ctx, env, rc)
	if err != nil {
		return false, err
	}
	provider := manifestParam(&pkg.Manifest, "createPipeline", "provider", "github-actions")
	kind, ok := pipelineKinds[provider]
	if !ok {
		return false, fmt.Errorf("scaffold: unsupported pipeline provider %q (only github-actions)", provider)
	}
	path := manifestParam(&pkg.Manifest, "createPipeline", "path", "k8s")
	project := manifestParam(&pkg.Manifest, "createPipeline", "project", "default")
	branch := repo.Branch
	if branch == "" {
		branch = "main"
	}
	// Lowercased to match the renderer's RFC 1123 app-name contract (the
	// committed manifest and this command must name the same Application).
	appName := "inari-" + strings.ToLower(component)
	// The component deploys into its tenant-scoped namespace (plan §6) —
	// same convention as the rendering step injects into the manifests.
	destNamespace := componentNamespace(rc.Tenant.Slug, component)
	manifest := renderer.RenderSingleClusterApplication(renderer.RenderParams{
		Name:       appName,
		ID:         appName, // empty AppPrefix keeps the computed name verbatim
		Project:    project,
		RepoURL:    repo.RepoURL,
		Path:       path,
		BaseBranch: branch,
		Namespace:  destNamespace,
		Prune:      true,
	})
	cmd := &agentv1.RegisterArgoCDApp{
		CommandId: rc.Run.ID,
		Name:      appName,
		Project:   project,
		Source: &agentv1.ApplicationSource{
			RepoUrl:        repo.RepoURL,
			Path:           path,
			TargetRevision: branch,
		},
		DestinationServer:    "https://kubernetes.default.svc",
		DestinationNamespace: destNamespace,
		SyncPolicy:           &agentv1.SyncPolicy{Automated: true, SelfHeal: true, Prune: true},
	}
	if err := enqueueRegisterApp(ctx, env.Registrar, rc.Tenant.ClusterID, rc.Run.ID, cmd); err != nil {
		return false, err
	}
	pipelineURL := kind.PipelineURL(repo.RepoURL)
	raw, err := json.Marshal(createPipelineResult{
		ApplicationName: appName, PipelineURL: pipelineURL,
		ClusterID: rc.Tenant.ClusterID, Application: string(manifest),
	})
	if err != nil {
		return false, err
	}
	step.Result = raw
	if err := mergeOutputs(rc, "pipelineUrl", pipelineURL); err != nil {
		return false, err
	}
	return true, nil
}

// bindRBACResult is the shape persisted for the binding-rbac step; its
// presence (with teamId) short-circuits re-entry.
type bindRBACResult struct {
	TeamID     string                      `json:"teamId"`
	TeamName   string                      `json:"teamName"`
	GroupPath  string                      `json:"groupPath"`
	Role       string                      `json:"role"`
	Member     string                      `json:"member,omitempty"`
	GrantID    string                      `json:"grantId,omitempty"`
	GrantState iam.ClusterAccessGrantState `json:"grantState,omitempty"`
}

// rbacRole validates a manifest bindRbac.role value against the reviewed
// native ClusterAccessGrant profiles. Retired enum values are accepted and
// mapped for template compatibility without restoring legacy role writes.
func rbacRole(raw string) (iam.ClusterAccessProfile, error) {
	switch raw {
	case string(iam.ClusterAccessAdmin), string(iam.ClusterAccessOperator), string(iam.ClusterAccessEditor), string(iam.ClusterAccessViewer):
		return iam.ClusterAccessProfile(raw), nil
	case "org-admin":
		return iam.ClusterAccessAdmin, nil
	case "platform-engineer":
		return iam.ClusterAccessOperator, nil
	case "developer":
		return iam.ClusterAccessEditor, nil
	}
	return "", fmt.Errorf("scaffold: invalid bindRbac.role %q", raw)
}

// stepBindingRBAC binds the tenant context into the scaffolded component:
// ensure a pure <component>-maintainers team, join the run creator, and propose
// a native grant for the exact target cluster. The grant stays proposed for
// independent confirmation; the scaffold actor never self-confirms access.
// Persisted results and the IAM proposal operation make retries idempotent.
func stepBindingRBAC(ctx context.Context, env *ExecEnv, rc *RunContext, step *types.ScaffoldRunStep) (bool, error) {
	var prev bindRBACResult
	if len(step.Result) > 0 {
		if err := json.Unmarshal(step.Result, &prev); err == nil && prev.TeamID != "" {
			return true, nil
		}
	}
	if env == nil || env.RBAC == nil {
		return false, errors.New("scaffold: no RBAC binder configured")
	}
	if rc.Tenant == nil || rc.Tenant.Slug == "" {
		return false, errors.New("scaffold: tenant context required for RBAC binding")
	}
	if env.Access == nil {
		return false, errors.New("scaffold: no native access granter configured")
	}
	if rc.Tenant.ClusterID == "" {
		return false, errors.New("scaffold: target cluster required for native access grant")
	}
	role := iam.ClusterAccessEditor
	var pkg *TemplatePackage
	if env.Templates != nil {
		var err error
		pkg, err = templatePackage(ctx, env, rc)
		if err != nil {
			return false, err
		}
		if role, err = rbacRole(manifestParam(&pkg.Manifest, "bindRbac", "role", string(iam.ClusterAccessEditor))); err != nil {
			return false, err
		}
	}
	var team *types.Team
	var teamName string
	gitopsKind := pkg != nil && pkg.Manifest.kind() == KindGitOpsRepo
	if gitopsKind {
		// Feature B: the owning team already exists (wizard dropdown) — map
		// it, never create a <component>-maintainers team.
		values, err := gitopsValues(rc)
		if err != nil {
			return false, err
		}
		team, err = resolveOwningTeam(ctx, env, rc, values.Team)
		if err != nil {
			return false, err
		}
		teamName = team.Name
	} else {
		component, err := componentName(rc)
		if err != nil {
			return false, err
		}
		teamName = componentMaintainersTeam(component)
		team, err = env.RBAC.EnsurePureTeam(ctx, rc.Actor, rc.Tenant.Slug, teamName)
		if err != nil {
			return false, fmt.Errorf("scaffold: ensure team %s: %w", teamName, err)
		}
	}
	member := ""
	// Component runs join the creator into the freshly created maintainers
	// team. gitops-repo runs must NOT join the creator into the owning team:
	// the team pre-exists, and joining it would let anyone with
	// deployments.create add themselves to any team via a run.
	if rc.Run.CreatedBy != "" && !gitopsKind {
		if err := env.RBAC.AddMember(ctx, rc.Actor, rc.Tenant.Slug, teamName, rc.Run.CreatedBy); err != nil {
			return false, fmt.Errorf("scaffold: add creator to %s: %w", teamName, err)
		}
		member = rc.Run.CreatedBy
	}
	grant, err := env.Access.ProposeClusterAccessGrant(ctx, rc.Tenant.OrgID, rc.Tenant.ClusterID, teamName, role, rc.Actor)
	if err != nil {
		return false, fmt.Errorf("scaffold: propose native access for team %s on cluster %s: %w", teamName, rc.Tenant.ClusterID, err)
	}
	raw, err := json.Marshal(bindRBACResult{
		TeamID: team.ID, TeamName: teamName, GroupPath: team.KeycloakGroupPath,
		Role: string(role), Member: member, GrantID: grant.ID, GrantState: grant.State,
	})
	if err != nil {
		return false, err
	}
	step.Result = raw
	return true, nil
}

// enqueueRegisterApp wraps agentv1.RegisterArgoCDApp for the agent command
// queue (same anypb + protojson envelope as
// orchestrator.enqueueAppRegistration). Command ID = "register-argocd-app:"
// + id → agent-side idempotent re-delivery.
func enqueueRegisterApp(ctx context.Context, reg AppRegistrar, clusterID, id string, cmd *agentv1.RegisterArgoCDApp) error {
	any, err := anypb.New(cmd)
	if err != nil {
		return err
	}
	raw, err := protojson.Marshal(any)
	if err != nil {
		return err
	}
	return reg.Enqueue(ctx, &types.AgentCommand{
		ID:        "register-argocd-app:" + id,
		ClusterID: clusterID,
		Type:      agentv1.EventTypeString(agentv1.EventType_EVENT_TYPE_REGISTER_ARGOCD_APP),
		Payload:   raw,
	})
}
