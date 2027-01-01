package scaffold

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/adoption"
	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/catalog"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/types"
)

// SemanticHandler is an unregistered semantic alternative to the legacy scaffold handler.
type SemanticHandler struct {
	svc         *SemanticService
	tenants     TenantResolver
	activity    adoption.ActivitySink
	activityLog *slog.Logger
}

func NewSemanticHandler(svc *SemanticService, tenants TenantResolver) *SemanticHandler {
	return &SemanticHandler{svc: svc, tenants: tenants}
}

func (h *SemanticHandler) WithActivitySink(sink adoption.ActivitySink) *SemanticHandler {
	h.activity = sink
	return h
}

func (h *SemanticHandler) recordActivity(ctx context.Context, org *types.Organization, id *authn.Identity, operation string) {
	if h.activity == nil || org == nil || id == nil {
		return
	}
	activityCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 250*time.Millisecond)
	defer cancel()
	if err := h.activity.RecordMeaningfulRead(activityCtx, org.ID, id.Subject, id.ActorClass, operation); err != nil {
		logger := h.activityLog
		if logger == nil {
			logger = slog.Default()
		}
		logger.ErrorContext(activityCtx, "adoption activity recording failed", "org_id", org.ID, "operation", operation, "error", err)
	}
}

// RegisterRoutes is called only by the deferred atomic integration switch.
func (h *SemanticHandler) RegisterRoutes(api huma.API) {
	huma.Register(api, huma.Operation{OperationID: "listTemplates", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/templates", Summary: "List semantically authorized software templates", Security: httpserver.SecurityRequirement()}, h.listTemplates)
	huma.Register(api, huma.Operation{OperationID: "getTemplate", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/templates/{name}", Summary: "Get an authorized software template", Security: httpserver.SecurityRequirement()}, h.getTemplate)
	huma.Register(api, huma.Operation{OperationID: "createScaffoldRun", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/templates/{name}/runs", Summary: "Create a scaffold run from an authorized template", Security: httpserver.SecurityRequirement()}, h.createRun)
	huma.Register(api, huma.Operation{OperationID: "getSourceTemplate", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/templates/{source}/{name}", Summary: "Get a source-qualified software template", Security: httpserver.SecurityRequirement()}, h.getSourceTemplate)
	huma.Register(api, huma.Operation{OperationID: "createSourceScaffoldRun", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/templates/{source}/{name}/runs", Summary: "Create a run for a source-qualified template", Security: httpserver.SecurityRequirement()}, h.createSourceRun)
	huma.Register(api, huma.Operation{OperationID: "getScaffoldRun", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/scaffold-runs/{runId}", Summary: "Get an authorized scaffold run", Security: httpserver.SecurityRequirement()}, h.getRun)
	huma.Register(api, huma.Operation{OperationID: "cancelScaffoldRun", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/scaffold-runs/{runId}/cancel", Summary: "Cancel an authorized scaffold run", Security: httpserver.SecurityRequirement()}, h.cancelRun)
	huma.Register(api, huma.Operation{OperationID: "retryScaffoldRun", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/scaffold-runs/{runId}/retry", Summary: "Retry an authorized failed scaffold run", Security: httpserver.SecurityRequirement()}, h.retryRun)
}

type semanticListTemplatesInput struct {
	Org    string `path:"org"`
	Limit  int    `query:"limit" minimum:"1" maximum:"100" default:"50" doc:"Candidate page size"`
	Offset int    `query:"offset" minimum:"0" maximum:"10000" doc:"Candidate page offset"`
}

type semanticListTemplatesOutput struct {
	Body struct {
		Templates  []TemplateSummary `json:"templates"`
		NextOffset *int              `json:"nextOffset,omitempty"`
		Narrowed   bool              `json:"narrowed,omitempty"`
	}
}

func (h *SemanticHandler) listTemplates(ctx context.Context, in *semanticListTemplatesInput) (*semanticListTemplatesOutput, error) {
	org, id, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	page, err := h.svc.ListTemplates(ctx, semanticScaffoldSubject(org, id), org.ID, types.CatalogListOptions{Limit: in.Limit, Offset: in.Offset})
	if err != nil {
		return nil, semanticScaffoldHTTPError(err, "templates not found")
	}
	out := &semanticListTemplatesOutput{}
	out.Body.Templates = page.Templates
	out.Body.NextOffset = page.NextOffset
	out.Body.Narrowed = page.Narrowed
	h.recordActivity(ctx, org, id, "listTemplates")
	return out, nil
}

func (h *SemanticHandler) getSourceTemplate(ctx context.Context, in *sourceTemplatePathInput) (*getTemplateOutput, error) {
	return h.getTemplateOperation(ctx, &templatePathInput{Org: in.Org, Name: in.Source + "/" + in.Name}, "getSourceTemplate")
}

func (h *SemanticHandler) createSourceRun(ctx context.Context, in *sourceCreateRunInput) (*createRunOutput, error) {
	return h.createRun(ctx, &createRunInput{Org: in.Org, Name: in.Source + "/" + in.Name, Body: in.Body})
}

func (h *SemanticHandler) getTemplate(ctx context.Context, in *templatePathInput) (*getTemplateOutput, error) {
	return h.getTemplateOperation(ctx, in, "getTemplate")
}

func (h *SemanticHandler) getTemplateOperation(ctx context.Context, in *templatePathInput, operation string) (*getTemplateOutput, error) {
	org, id, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	template, err := h.svc.GetTemplate(ctx, semanticScaffoldSubject(org, id), org.ID, in.Name)
	if err != nil {
		return nil, semanticScaffoldHTTPError(err, "template not found")
	}
	out := &getTemplateOutput{}
	out.Body.Template = *template
	h.recordActivity(ctx, org, id, operation)
	return out, nil
}

func (h *SemanticHandler) createRun(ctx context.Context, in *createRunInput) (*createRunOutput, error) {
	org, id, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	values, err := json.Marshal(in.Body.Values)
	if err != nil {
		return nil, huma.Error400BadRequest("values must be a JSON object")
	}
	run, steps, existed, err := h.svc.CreateRun(ctx, semanticScaffoldSubject(org, id), org.ID, in.Name, in.Body.Version, in.Body.DisplayName, values)
	if mapped := scaffoldAdmissionError(err); mapped != nil {
		return nil, mapped
	}
	var validation *ValidationError
	var connection *ErrGitConnectionRequired
	switch {
	case errors.As(err, &connection):
		return nil, huma.Error409Conflict(connection.Error(), fmt.Errorf("connectUrl: %s", connection.ConnectURL))
	case errors.As(err, &validation):
		errs := make([]error, 0, len(validation.Fields))
		for _, field := range validation.Fields {
			errs = append(errs, fmt.Errorf("%s: %s", field.Path, field.Message))
		}
		return nil, huma.Error422UnprocessableEntity("values failed template schema validation", errs...)
	case errors.Is(err, ErrTemplateNotFound):
		return nil, huma.Error404NotFound("template not found")
	case errors.Is(err, ErrVersionNotFound):
		return nil, huma.Error400BadRequest("unknown template version")
	case errors.Is(err, catalog.ErrSemanticPermissionDenied):
		return nil, huma.Error403Forbidden("insufficient permissions")
	case err != nil:
		return nil, err
	}
	out := &createRunOutput{Status: http.StatusCreated}
	if existed {
		out.Status = http.StatusOK
	}
	out.Body.Run = h.toRunView(ctx, run, steps)
	return out, nil
}

func (h *SemanticHandler) getRun(ctx context.Context, in *runPathInput) (*getRunOutput, error) {
	org, id, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	run, steps, err := h.svc.GetRun(ctx, semanticScaffoldSubject(org, id), org.ID, in.RunID)
	if err != nil {
		return nil, semanticScaffoldHTTPError(err, "scaffold run not found")
	}
	out := &getRunOutput{}
	out.Body.Run = h.toRunView(ctx, run, steps)
	return out, nil
}

func (h *SemanticHandler) cancelRun(ctx context.Context, in *runPathInput) (*struct{}, error) {
	org, id, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	err = h.svc.CancelRun(ctx, semanticScaffoldSubject(org, id), org.ID, in.RunID)
	if errors.Is(err, ErrRunNotFound) {
		return nil, huma.Error404NotFound("scaffold run not found")
	}
	if errors.Is(err, ErrInvalidState) {
		return nil, huma.Error409Conflict("run is already terminal")
	}
	return nil, semanticScaffoldHTTPError(err, "scaffold run not found")
}

func (h *SemanticHandler) retryRun(ctx context.Context, in *runPathInput) (*retryRunOutput, error) {
	org, id, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	run, steps, err := h.svc.RetryRun(ctx, semanticScaffoldSubject(org, id), org.ID, in.RunID)
	if mapped := scaffoldAdmissionError(err); mapped != nil {
		return nil, mapped
	}
	if errors.Is(err, ErrRunNotFound) {
		return nil, huma.Error404NotFound("scaffold run not found")
	}
	if errors.Is(err, ErrInvalidState) {
		return nil, huma.Error409Conflict("only a failed run can be retried")
	}
	if err != nil {
		return nil, semanticScaffoldHTTPError(err, "scaffold run not found")
	}
	out := &retryRunOutput{}
	out.Body.Run = h.toRunView(ctx, run, steps)
	return out, nil
}

func (h *SemanticHandler) toRunView(ctx context.Context, run *types.ScaffoldRun, steps []types.ScaffoldRunStep) runView {
	view := runView{
		ID: run.ID, TemplateID: run.TemplateItemID, TemplateName: h.svc.svc.TemplateNameForRun(ctx, run),
		ArtifactDigest: run.TemplateDigest, Version: run.TemplateVersion, DisplayName: run.DisplayName,
		Phase: string(run.Phase), Outputs: run.Outputs, Error: run.Error, CreatedBy: run.CreatedBy,
		CreatedAt: run.CreatedAt, UpdatedAt: run.UpdatedAt, Steps: make([]stepView, 0, len(steps)),
	}
	if item, err := h.svc.svc.catalog.GetItemByID(ctx, run.TemplateItemID); err == nil {
		view.SourceID = item.SourceID
		view.TrustTier = item.TrustTier
		view.Unsigned = item.Unsigned
	}
	for _, step := range steps {
		view.Steps = append(view.Steps, stepView{Name: step.Name, State: step.State, Attempts: step.Attempts, Error: step.Error})
	}
	return view
}

func (h *SemanticHandler) authorize(ctx context.Context, slug string) (*types.Organization, *authn.Identity, error) {
	id := httpserver.IdentityFromContext(ctx)
	if id == nil {
		return nil, nil, huma.Error401Unauthorized("unauthenticated")
	}
	if !id.MemberOf(slug) {
		return nil, nil, huma.Error403Forbidden("not a member of this organization")
	}
	org, err := h.tenants.GetTenant(ctx, slug)
	if errors.Is(err, tenancy.ErrOrgNotFound) {
		return nil, nil, huma.Error404NotFound("organization not found")
	}
	if err != nil {
		return nil, nil, err
	}
	return org, id, nil
}

func semanticScaffoldSubject(org *types.Organization, id *authn.Identity) authz.Subject {
	return authz.Subject{OrgID: authz.OrgID(org.ID), UserID: id.Subject}
}

func semanticScaffoldHTTPError(err error, notFound string) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, catalog.ErrSemanticPermissionDenied) {
		return huma.Error403Forbidden("insufficient permissions")
	}
	if errors.Is(err, ErrTemplateNotFound) || errors.Is(err, ErrRunNotFound) {
		return huma.Error404NotFound(notFound)
	}
	return err
}
