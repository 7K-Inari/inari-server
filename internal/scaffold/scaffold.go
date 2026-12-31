// Package scaffold implements the Scaffolding / Software Templates module
// (M8, plan §4/§10): tenants browse template catalog items
// (source='template') at their effective version, submit wizard values
// validated against the version's JSON Schema, and poll the resulting
// scaffold run through its phases. This wave delivers the module core —
// store, service, HTTP API; the step runner / reconcile loop is W3.
package scaffold

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/santhosh-tekuri/jsonschema/v6"

	trustedsource "github.com/7K-Inari/inari-api/contract/trustedsource/v1"
	"github.com/7K-Inari/inari-server/internal/artifactadmission"
	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/catalog"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/orchestrator/gitprovider"
	"github.com/7K-Inari/inari-server/internal/types"
)

// ErrTemplateNotFound is returned for unknown (or invisible) templates.
var ErrTemplateNotFound = errors.New("scaffold: template not found")

// ErrVersionNotFound is returned when the requested template version does
// not exist.
var ErrVersionNotFound = errors.New("scaffold: template version not found")

// stepNames is the canonical phase execution order for component
// templates (plan §3): phases map 1:1 to steps.
var stepNames = []string{
	"rendering", "creating-repo", "creating-pipeline", "registering-catalog", "binding-rbac",
}

// stepNamesGitOpsRepo is the pipeline for kind: gitops-repo (Feature B,
// parent plan §5): creating-pipeline/registering-catalog are replaced by
// registering-repo/attaching-root-app.
var stepNamesGitOpsRepo = []string{
	"rendering", "creating-repo", "registering-repo", "attaching-root-app", "binding-rbac",
}

// stepNamesForKind maps a template kind onto its pipeline step order.
var stepNamesForKind = map[string][]string{
	KindComponent:  stepNames,
	KindGitOpsRepo: stepNamesGitOpsRepo,
}

// allStepNames is the union of every known step in canonical order; it
// orders ListSteps (array_position) across both pipeline kinds.
var allStepNames = []string{
	"rendering", "creating-repo", "creating-pipeline", "registering-catalog",
	"registering-repo", "attaching-root-app", "binding-rbac",
}

// stepOrderForKind returns the pipeline order for a kind, falling back to
// the component order for unknown kinds (fail-safe backward compat).
func stepOrderForKind(kind string) []string {
	if order, ok := stepNamesForKind[kind]; ok {
		return order
	}
	return stepNames
}

// newUUID returns a random v4 UUID (same scheme as tenantzonefactory).
func newUUID() string {
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	buf[6] = (buf[6] & 0x0f) | 0x40
	buf[8] = (buf[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", buf[0:4], buf[4:6], buf[6:8], buf[8:10], buf[10:16])
}

// Config carries the scaffold knobs (config.Config subset, M8.W1).
type Config struct {
	MaxAttempts int    // per-step attempt budget (default 5)
	GitOrg      string // git organization/owner receiving scaffolded repos
	Environment trustedsource.Environment
	// RunTTL is the retention for terminal (completed/failed) runs; the
	// reconcile loop reaps older ones (M8.W6). <= 0 disables the reaper.
	RunTTL time.Duration
}

// --- Consumer-side seams (parent plan §10). Declared narrow here, wired
// in main.go; the runner (W3) and phase steps (W4) consume them. All are
// optional until then.

// GitProvider is the git backend subset scaffolding needs
// (orchestrator/gitprovider.Provider).
type GitProvider interface {
	EnsureRepo(ctx context.Context, repo string) (cloneURL string, err error)
	CommitFiles(ctx context.Context, repo, branch string, files []gitprovider.File, message string) (*gitprovider.Result, error)
}

// (CatalogUpserter is declared in template_source.go — the template sync
// and the run engine share it.)

// RBACBinder ensures the component's maintainers team and joins the run
// creator without selecting a legacy org role (tenancy.Service subset).
type RBACBinder interface {
	EnsurePureTeam(ctx context.Context, actor, slug, name string) (*types.Team, error)
	AddMember(ctx context.Context, actor, slug, teamName, userID string) error
}

// ClusterAccessGranter proposes reviewable access for the exact target cluster.
// Implementations must make retries idempotent and must not self-confirm grants.
type ClusterAccessGranter interface {
	ProposeClusterAccessGrant(ctx context.Context, orgID, clusterID, team string, profile iam.ClusterAccessProfile, actor string) (iam.ClusterAccessGrant, error)
}

// AppRegistrar enqueues agent commands (agentgateway.Queue subset) — the
// pull-model path for registering the component's ArgoCD Application.
type AppRegistrar interface {
	Enqueue(ctx context.Context, cmd *types.AgentCommand) error
}

// TemplateCatalog reads template catalog items at a tenant's effective
// version (catalog.Service).
type TemplateCatalog interface {
	ListVisible(ctx context.Context, orgID string, opts types.CatalogListOptions) ([]catalog.ItemView, int, error)
	EffectiveVersion(ctx context.Context, orgID, itemID, channel string) (string, error)
	GetVersion(ctx context.Context, itemID, version string) (*types.CatalogItemVersion, error)
	GetItemByID(ctx context.Context, itemID string) (*types.CatalogItem, error)
}

// Service orchestrates template browsing and scaffold run lifecycle: DB
// projection + audit + outbox in TXs, schema validation, idempotent
// creation. The reconcile engine (service.go) drives run execution.
type Service struct {
	db      *db.DB
	store   *Store
	audit   *audit.Store
	catalog TemplateCatalog
	cfg     Config
	log     *slog.Logger
	newID   func() string

	exec *ExecEnv // W3/W4 step-engine seams (wired via WithExecEnv)

	locksMu sync.Mutex
	locks   map[string]*sync.Mutex // per-run driver serialization
}

// NewService builds the module service.
func NewService(d *db.DB, store *Store, auditStore *audit.Store, cat TemplateCatalog, cfg Config, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = 5
	}
	return &Service{db: d, store: store, audit: auditStore, catalog: cat, cfg: cfg, log: log, newID: newUUID, locks: map[string]*sync.Mutex{}}
}

// TemplateSummary is the list-row view of a template (UI wizard browse).
type TemplateSummary struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	DisplayName    string   `json:"displayName"`
	Description    string   `json:"description"`
	SourceID       string   `json:"sourceId,omitempty"`
	TrustTier      string   `json:"trustTier,omitempty"`
	Unsigned       bool     `json:"unsigned,omitempty"`
	SourceState    string   `json:"sourceState,omitempty"`
	PackageVersion string   `json:"packageVersion,omitempty"`
	ArtifactDigest string   `json:"artifactDigest,omitempty"`
	Tags           []string `json:"tags,omitempty"`
	Version        string   `json:"version"`
	// Kind is the template's pipeline kind (component | gitops-repo);
	// empty on old payloads means component.
	Kind string `json:"kind,omitempty"`
}

// TemplateDetail adds the wizard schemas to the summary.
type TemplateDetail struct {
	TemplateSummary
	Schema   json.RawMessage `json:"schema,omitempty"`
	UISchema json.RawMessage `json:"uiSchema,omitempty"`
}

// ListTemplates returns the template catalog items visible to the tenant
// at their effective versions (plan §3).
func (s *Service) ListTemplates(ctx context.Context, orgID string) ([]TemplateSummary, error) {
	items, _, err := s.catalog.ListVisible(ctx, orgID, types.CatalogListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]TemplateSummary, 0, len(items))
	for i := range items {
		it := &items[i]
		if it.Source != types.CatalogSourceTemplate {
			continue
		}
		sum, err := s.summary(ctx, orgID, it)
		if err != nil {
			// An item with no resolvable version is not a usable template;
			// skip rather than fail the whole listing.
			s.log.Warn("scaffold: skipping template without resolvable version", "item", it.ID, "error", err)
			continue
		}
		out = append(out, *sum)
	}
	return out, nil
}

// GetTemplate returns one template's detail: summary + schema + optional
// uiSchema from the tenant's effective version.
func (s *Service) GetTemplate(ctx context.Context, orgID, name string) (*TemplateDetail, error) {
	it, err := s.resolveTemplate(ctx, orgID, name)
	if err != nil {
		return nil, err
	}
	sum, err := s.summary(ctx, orgID, it)
	if err != nil {
		return nil, err
	}
	ver, err := s.catalog.GetVersion(ctx, it.ID, sum.Version)
	if err != nil {
		return nil, fmt.Errorf("scaffold: template version %s: %w", sum.Version, err)
	}
	return &TemplateDetail{TemplateSummary: *sum, Schema: ver.Schema, UISchema: ver.UIHints}, nil
}

// summary projects one template item at the tenant's effective version.
func (s *Service) summary(ctx context.Context, orgID string, it *catalog.ItemView) (*TemplateSummary, error) {
	version, err := s.catalog.EffectiveVersion(ctx, orgID, it.ID, "")
	if err != nil {
		return nil, err
	}
	sum := &TemplateSummary{
		ID: it.ID, Name: it.Name, DisplayName: it.DisplayName,
		Description: it.Description, SourceID: it.SourceID, TrustTier: it.TrustTier,
		Unsigned: it.Unsigned, SourceState: it.SourceState, Version: version,
	}
	if ver, err := s.catalog.GetVersion(ctx, it.ID, version); err == nil {
		sum.PackageVersion = ver.PackageVersion
		if sum.PackageVersion == "" {
			sum.PackageVersion = ver.Version
		}
		sum.ArtifactDigest = ver.ArtifactDigest
		sum.Tags = parseTags(ver.Payload)
		sum.Kind = payloadKind(ver.Payload)
	}
	return sum, nil
}

// resolveTemplate finds a visible template only by canonical source-qualified
// item ID. Bare short names and legacy template:<name> aliases are not resolved.
func (s *Service) resolveTemplate(ctx context.Context, orgID, name string) (*catalog.ItemView, error) {
	items, _, err := s.catalog.ListVisible(ctx, orgID, types.CatalogListOptions{})
	if err != nil {
		return nil, err
	}
	for i := range items {
		it := &items[i]
		if it.Source == types.CatalogSourceTemplate && it.ID == name {
			return it, nil
		}
	}
	return nil, ErrTemplateNotFound
}

// parseTags extracts optional template tags from a version payload
// ({"manifest": {"tags": [...]}} written by the template sync); absent or
// malformed payloads yield nil.
func parseTags(payload json.RawMessage) []string {
	var p struct {
		Manifest struct {
			Tags []string `json:"tags"`
		} `json:"manifest"`
	}
	if len(payload) == 0 || json.Unmarshal(payload, &p) != nil {
		return nil
	}
	return p.Manifest.Tags
}

// FieldError is one wizard-values schema violation.
type FieldError struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

// ValidationError aggregates schema violations; the handler maps it to
// HTTP 422.
type ValidationError struct {
	Fields []FieldError
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("scaffold: values failed template schema validation (%d field errors)", len(e.Fields))
}

// validateValues checks wizard answers against the version's schema.json.
// An empty schema accepts anything. Schema compile errors are server
// faults (plain error); instance violations produce *ValidationError.
func validateValues(schemaRaw, values json.RawMessage) error {
	if len(schemaRaw) == 0 {
		return nil
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemaRaw))
	if err != nil {
		return fmt.Errorf("scaffold: parse template schema: %w", err)
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource("schema.json", doc); err != nil {
		return fmt.Errorf("scaffold: load template schema: %w", err)
	}
	sch, err := compiler.Compile("schema.json")
	if err != nil {
		return fmt.Errorf("scaffold: compile template schema: %w", err)
	}
	var v any
	if len(values) > 0 {
		dec := json.NewDecoder(bytes.NewReader(values))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			return &ValidationError{Fields: []FieldError{{Path: "", Message: "values is not valid JSON"}}}
		}
	}
	if v == nil {
		v = map[string]any{}
	}
	verr := sch.Validate(v)
	var schemaErr *jsonschema.ValidationError
	if errors.As(verr, &schemaErr) {
		return &ValidationError{Fields: collectFieldErrors(schemaErr)}
	}
	return verr
}

// collectFieldErrors flattens the validation error tree into leaf
// instance-location/message pairs.
func collectFieldErrors(ve *jsonschema.ValidationError) []FieldError {
	if len(ve.Causes) == 0 {
		path := ""
		for _, seg := range ve.InstanceLocation {
			path += "/" + seg
		}
		return []FieldError{{Path: path, Message: ve.Error()}}
	}
	var out []FieldError
	for _, c := range ve.Causes {
		out = append(out, collectFieldErrors(c)...)
	}
	return out
}

// idempotencyKey derives the dedup key for run creation: retries of the
// same wizard submit (same org, template, version, canonical values) map
// to the same run.
func idempotencyKey(orgID, templateName, version string, values json.RawMessage) string {
	h := sha256.New()
	h.Write([]byte(orgID))
	h.Write([]byte{0})
	h.Write([]byte(templateName))
	h.Write([]byte{0})
	h.Write([]byte(version))
	h.Write([]byte{0})
	h.Write(canonicalJSON(values))
	return hex.EncodeToString(h.Sum(nil))
}

// canonicalJSON normalizes JSON for hashing: a decode/re-marshal round
// trip sorts object keys and drops insignificant whitespace, so
// semantically equal values hash identically. Numbers decode as
// json.Number to preserve their literal form. Undecodable input (already
// rejected by validation upstream) is hashed as-is.
func canonicalJSON(raw json.RawMessage) []byte {
	if len(raw) == 0 {
		return nil
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return raw
	}
	b, err := json.Marshal(v)
	if err != nil {
		return raw
	}
	return b
}

func (s *Service) admitTemplate(ctx context.Context, item *catalog.ItemView, version string) (*catalog.AdmittedVersion, error) {
	if item.SourceID == "" {
		return nil, nil
	}
	admitter, ok := s.catalog.(interface {
		AdmitVersion(context.Context, string, string, trustedsource.Environment) (*catalog.AdmittedVersion, error)
	})
	if !ok {
		return nil, &artifactadmission.Error{Code: artifactadmission.CodeUnavailable, Ref: item.ID, Err: errors.New("template admission seam is not configured"), Temporary: true}
	}
	return admitter.AdmitVersion(ctx, item.ID, version, s.cfg.Environment)
}

var ErrTemplateDigestMismatch = errors.New("scaffold: template digest does not match reviewed plan")

// CreateRun validates the wizard values against the template version's
// schema and persists the run plus its initial (pending) step rows with
// audit + outbox in one transaction. Retries with identical inputs return
// the existing run (existed=true) instead of creating a duplicate.
func (s *Service) CreateRun(ctx context.Context, actor, orgID, name, version, displayName string, values json.RawMessage) (*types.ScaffoldRun, []types.ScaffoldRunStep, bool, error) {
	return s.CreateRunExact(ctx, actor, orgID, name, version, displayName, values, "")
}

// CreateRunExact additionally requires the admitted template digest to match
// the digest reviewed in a DeploymentPlan before any run is persisted.
func (s *Service) CreateRunExact(ctx context.Context, actor, orgID, name, version, displayName string, values json.RawMessage, expectedDigest string) (*types.ScaffoldRun, []types.ScaffoldRunStep, bool, error) {
	it, err := s.resolveTemplate(ctx, orgID, name)
	if err != nil {
		return nil, nil, false, err
	}
	return s.createRunExactItem(ctx, actor, orgID, it, version, displayName, values, expectedDigest)
}

// createRunExactItem persists a run after the caller has resolved and authorized
// the template. Legacy and semantic consumers retain independent resolution.
func (s *Service) createRunExactItem(ctx context.Context, actor, orgID string, it *catalog.ItemView, version, displayName string, values json.RawMessage, expectedDigest string) (*types.ScaffoldRun, []types.ScaffoldRunStep, bool, error) {
	var err error
	if version == "" {
		if version, err = s.catalog.EffectiveVersion(ctx, orgID, it.ID, ""); err != nil {
			return nil, nil, false, ErrTemplateNotFound
		}
	}
	ver, err := s.catalog.GetVersion(ctx, it.ID, version)
	if err != nil {
		return nil, nil, false, ErrVersionNotFound
	}
	admitted, err := s.admitTemplate(ctx, it, version)
	if err != nil {
		return nil, nil, false, err
	}
	if admitted != nil && admitted.Version != nil {
		ver = admitted.Version
	}
	if expectedDigest != "" && ver.ArtifactDigest != expectedDigest {
		return nil, nil, false, ErrTemplateDigestMismatch
	}
	if err := validateValues(ver.Schema, values); err != nil {
		return nil, nil, false, err
	}
	scope := payloadScope(ver.Payload)
	if scope == ScopeUser {
		if err := s.preflightUserGit(ctx, actor, orgID); err != nil {
			return nil, nil, false, err
		}
	}
	if displayName == "" {
		displayName = defaultDisplayName(it, values)
	}
	kind := payloadKind(ver.Payload)
	order := stepOrderForKind(kind)
	key := idempotencyKey(orgID, it.ID+"@"+ver.ArtifactDigest, version, values)
	run := &types.ScaffoldRun{
		ID: "run:" + s.newID(), OrgID: orgID, TemplateItemID: it.ID,
		TemplateVersion: version, TemplateDigest: ver.ArtifactDigest, DisplayName: displayName, Values: values,
		Phase: types.ScaffoldPhasePending, IdempotencyKey: key, CreatedBy: actor,
	}
	steps := make([]types.ScaffoldRunStep, 0, len(order))
	for _, n := range order {
		steps = append(steps, types.ScaffoldRunStep{
			RunID: run.ID, Name: n, State: types.ScaffoldStepPending, MaxAttempts: s.cfg.MaxAttempts,
		})
	}
	err = s.db.WithTx(ctx, func(tx pgx.Tx) error {
		if err := s.store.CreateRun(ctx, tx, run, steps); err != nil {
			return err
		}
		if err := s.audit.Record(ctx, tx, &types.AuditEvent{
			OrgID: orgID, Actor: actor, Action: "scaffold.run_created",
			ObjectType: "scaffold_run", ObjectID: run.ID,
			Payload: json.RawMessage(fmt.Sprintf(`{"template":%q,"version":%q,"displayName":%q,"scope":%q,"kind":%q}`, it.Name, version, displayName, scope, kind)),
		}); err != nil {
			return err
		}
		return audit.AppendOutbox(ctx, tx, orgID, types.EventScaffoldRunCreated, types.ScaffoldRunPayload{
			OrgID: orgID, RunID: run.ID, TemplateName: it.Name, Version: version, Phase: string(run.Phase),
		})
	})
	if errors.Is(err, ErrIdempotencyConflict) {
		existing, err := s.store.GetRunByIdempotencyKey(ctx, s.db.Pool, orgID, key)
		if err != nil {
			return nil, nil, false, err
		}
		existingSteps, err := s.store.ListSteps(ctx, s.db.Pool, existing.ID)
		if err != nil {
			return nil, nil, false, err
		}
		return existing, existingSteps, true, nil
	}
	if err != nil {
		return nil, nil, false, err
	}
	return run, steps, false, nil
}

// payloadKind extracts the manifest's kind from a catalog version payload
// written by the template sync (Feature B); absent or malformed payloads
// yield the backward-compatible component default.
func payloadKind(payload json.RawMessage) string {
	var p struct {
		Manifest TemplateManifest `json:"manifest"`
	}
	if len(payload) == 0 || json.Unmarshal(payload, &p) != nil {
		return KindComponent
	}
	return p.Manifest.kind()
}

// payloadScope extracts the manifest's scaffold.scope from a catalog
// version payload written by the template sync (M8.W6); absent or
// malformed payloads yield the fail-safe platform default.
func payloadScope(payload json.RawMessage) string {
	var p struct {
		Manifest TemplateManifest `json:"manifest"`
	}
	if len(payload) == 0 || json.Unmarshal(payload, &p) != nil {
		return ScopePlatform
	}
	return p.Manifest.Scaffold.scope()
}

// preflightUserGit enforces the user-scope connection policy at run
// creation (M8.W6): the initiating user must have a connected git
// identity unless the tenant's userTemplateFallback=platform_app policy
// applies (the run then falls back at execution time, audited via
// scaffold.git.fallback). Returns *ErrGitConnectionRequired for the typed
// 409; other resolution errors are hard failures (never silent fallback).
func (s *Service) preflightUserGit(ctx context.Context, actor, orgID string) error {
	env := s.execEnv()
	var rerr error
	if env.UserGit == nil {
		rerr = gitprovider.ErrUserModelUnsupported
	} else {
		_, _, rerr = env.UserGit.ForUser(ctx, orgID, actor)
	}
	if rerr == nil {
		return nil
	}
	_, providerName, ok := classifyUserGitErr(rerr)
	if !ok {
		return fmt.Errorf("scaffold: resolve user git identity: %w", rerr)
	}
	fallback := ""
	if env.GitConfigs != nil {
		cfg, err := env.GitConfigs.GitConfigForOrg(ctx, orgID)
		if err != nil {
			return fmt.Errorf("scaffold: resolve tenant git config: %w", err)
		}
		if cfg != nil {
			fallback = cfg.UserTemplateFallback
		}
	}
	if fallback == "platform_app" {
		return nil
	}
	slug := ""
	if env.Tenants != nil {
		if t, err := env.Tenants.ResolveTenant(ctx, orgID); err == nil && t != nil {
			slug = t.Slug
		}
	}
	return &ErrGitConnectionRequired{OrgSlug: slug, Provider: providerName, ConnectURL: connectURL(slug, providerName)}
}

// defaultDisplayName derives a run display name from the wizard "name"
// answer, falling back to the template name.
func defaultDisplayName(it *catalog.ItemView, values json.RawMessage) string {
	var v struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(values, &v) == nil && v.Name != "" {
		return v.Name
	}
	return it.Name
}

// GetRun returns one run with its steps (org-scoped).
func (s *Service) GetRun(ctx context.Context, orgID, runID string) (*types.ScaffoldRun, []types.ScaffoldRunStep, error) {
	run, err := s.store.GetRun(ctx, s.db.Pool, orgID, runID)
	if err != nil {
		return nil, nil, err
	}
	steps, err := s.store.ListSteps(ctx, s.db.Pool, run.ID)
	if err != nil {
		return nil, nil, err
	}
	return run, steps, nil
}

// TemplateNameForRun resolves the run's catalog item name for the API
// contract (templateName).
func (s *Service) TemplateNameForRun(ctx context.Context, run *types.ScaffoldRun) string {
	item, err := s.catalog.GetItemByID(ctx, run.TemplateItemID)
	if err != nil {
		return run.TemplateItemID
	}
	return item.Name
}

func (s *Service) admitRunForRetry(ctx context.Context, run *types.ScaffoldRun) error {
	if s.execEnv().Catalog == nil {
		// DB-free runner tests exercise internal file sources only. Live
		// wiring always supplies Catalog for source admission.
		return nil
	}
	_, err := admitVersionForRun(ctx, s.catalog, s.cfg.Environment, run)
	return err
}

// RetryRun resumes a failed run from its first non-completed step (M8.W6,
// parent plan §5.3): completed steps keep their results, everything else
// resets with a fresh attempt budget, and the approval hold (if any) is
// dropped so a requiresApproval template re-gates. Retrying a non-failed
// run is a conflict; the reconcile loop claims the reset run on its next
// tick.
func (s *Service) RetryRun(ctx context.Context, actor, orgID, runID string) (*types.ScaffoldRun, []types.ScaffoldRunStep, error) {
	run, err := s.store.GetRun(ctx, s.db.Pool, orgID, runID)
	if err != nil {
		return nil, nil, err
	}
	if run.Phase != types.ScaffoldPhaseFailed {
		return nil, nil, ErrInvalidState
	}
	if err := s.admitRunForRetry(ctx, run); err != nil {
		return nil, nil, err
	}
	steps, err := s.store.ListSteps(ctx, s.db.Pool, run.ID)
	if err != nil {
		return nil, nil, err
	}
	next := types.ScaffoldPhasePending
	for _, st := range steps {
		if st.State != types.ScaffoldStepCompleted {
			next = types.ScaffoldPhase(st.Name)
			break
		}
	}
	outputs, err := deleteOutput(run.Outputs, approvalHoldKey)
	if err != nil {
		return nil, nil, err
	}
	err = s.db.WithTx(ctx, func(tx pgx.Tx) error {
		if err := s.store.ResetForRetry(ctx, tx, run.ID, next, outputs); err != nil {
			return err
		}
		if err := s.audit.Record(ctx, tx, &types.AuditEvent{
			OrgID: orgID, Actor: actor, Action: "scaffold.run_retried",
			ObjectType: "scaffold_run", ObjectID: run.ID,
			Payload: json.RawMessage(fmt.Sprintf(`{"phase":%q}`, next)),
		}); err != nil {
			return err
		}
		return audit.AppendOutbox(ctx, tx, orgID, types.EventScaffoldRunRetried, types.ScaffoldRunPayload{
			OrgID: orgID, RunID: run.ID, Version: run.TemplateVersion, Phase: string(next),
		})
	})
	if err != nil {
		return nil, nil, err
	}
	run, err = s.store.GetRun(ctx, s.db.Pool, orgID, runID)
	if err != nil {
		return nil, nil, err
	}
	steps, err = s.store.ListSteps(ctx, s.db.Pool, run.ID)
	if err != nil {
		return nil, nil, err
	}
	return run, steps, nil
}

// CancelRun raises the cooperative cancel flag (plan §5.4): the reconcile
// loop checks it before each step; already-created outputs are retained.
// Cancelling a terminal run is a conflict; cancelling twice is a no-op.
func (s *Service) CancelRun(ctx context.Context, actor, orgID, runID string) error {
	run, err := s.store.GetRun(ctx, s.db.Pool, orgID, runID)
	if err != nil {
		return err
	}
	if run.Phase == types.ScaffoldPhaseCompleted || run.Phase == types.ScaffoldPhaseFailed {
		return ErrInvalidState
	}
	if run.CancelledAt != nil {
		return nil
	}
	return s.db.WithTx(ctx, func(tx pgx.Tx) error {
		if err := s.store.SetCancelled(ctx, tx, run.ID); err != nil {
			return err
		}
		if err := s.audit.Record(ctx, tx, &types.AuditEvent{
			OrgID: orgID, Actor: actor, Action: "scaffold.run_cancelled",
			ObjectType: "scaffold_run", ObjectID: run.ID,
			Payload: json.RawMessage(fmt.Sprintf(`{"phase":%q}`, run.Phase)),
		}); err != nil {
			return err
		}
		return audit.AppendOutbox(ctx, tx, orgID, types.EventScaffoldRunCancelled, types.ScaffoldRunPayload{
			OrgID: orgID, RunID: run.ID, Version: run.TemplateVersion, Phase: string(run.Phase),
		})
	})
}
