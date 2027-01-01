package catalog

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/adoption"
	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/types"
)

// SemanticHandler is an unregistered semantic alternative to the legacy catalog handler.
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
	huma.Register(api, huma.Operation{OperationID: "listCatalog", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/catalog", Summary: "List semantically authorized catalog items", Security: httpserver.SecurityRequirement()}, h.listCatalog)
	huma.Register(api, huma.Operation{OperationID: "getCatalogItem", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/catalog/{item}", Summary: "Get a semantically authorized catalog item", Security: httpserver.SecurityRequirement()}, h.getItem)
	huma.Register(api, huma.Operation{OperationID: "pinCatalogVersion", Method: http.MethodPut, Path: "/api/v1/tenants/{org}/catalog/{item}/pin", Summary: "Pin an authorized catalog item version", Security: httpserver.SecurityRequirement()}, h.setPin)
	huma.Register(api, huma.Operation{OperationID: "unpinCatalogVersion", Method: http.MethodDelete, Path: "/api/v1/tenants/{org}/catalog/{item}/pin", Summary: "Remove an authorized catalog version pin", Security: httpserver.SecurityRequirement()}, h.deletePin)
	huma.Register(api, huma.Operation{OperationID: "syncCatalog", Method: http.MethodPost, Path: "/api/v1/admin/catalog/sync", Summary: "Sync trusted catalog sources", Security: httpserver.SecurityRequirement()}, h.syncCatalog)
	huma.Register(api, huma.Operation{OperationID: "listCatalogSources", Method: http.MethodGet, Path: "/api/v1/admin/catalog/sources", Summary: "List catalog source health", Security: httpserver.SecurityRequirement()}, h.listCatalogSources)
	huma.Register(api, huma.Operation{OperationID: "listTemplateSources", Method: http.MethodGet, Path: "/api/v1/admin/templates/sources", Summary: "List template source health", Security: httpserver.SecurityRequirement()}, h.listTemplateSources)
	huma.Register(api, huma.Operation{OperationID: "syncTemplates", Method: http.MethodPost, Path: "/api/v1/admin/templates/sync", Summary: "Sync trusted template sources", Security: httpserver.SecurityRequirement()}, h.syncTemplates)
	huma.Register(api, huma.Operation{OperationID: "getSourceCatalogItem", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/catalog/{source}/{name}", Summary: "Get a source-qualified catalog item", Security: httpserver.SecurityRequirement()}, h.getSourceItem)
	huma.Register(api, huma.Operation{OperationID: "pinSourceCatalogVersion", Method: http.MethodPut, Path: "/api/v1/tenants/{org}/catalog/{source}/{name}/pin", Summary: "Pin a source-qualified catalog item version", Security: httpserver.SecurityRequirement()}, h.setSourcePin)
	huma.Register(api, huma.Operation{OperationID: "unpinSourceCatalogVersion", Method: http.MethodDelete, Path: "/api/v1/tenants/{org}/catalog/{source}/{name}/pin", Summary: "Remove a source-qualified version pin", Security: httpserver.SecurityRequirement()}, h.deleteSourcePin)
}

type semanticListCatalogInput struct {
	Org       string `path:"org"`
	Cluster   string `query:"cluster" doc:"Cluster ID; intersects discovered capabilities"`
	Query     string `query:"q" doc:"Free-text search"`
	Source    string `query:"source" enum:"curated,discovered,platform" doc:"Filter by item kind"`
	SourceID  string `query:"sourceId" doc:"Filter by server-assigned source ID"`
	TrustTier string `query:"trustTier" enum:"official,reviewed,experimental" doc:"Filter by source trust tier"`
	Category  string `query:"category" doc:"Filter by package category"`
	Sort      string `query:"sort" enum:"name,name-desc,newest,oldest" default:"name" doc:"Sort order"`
	Limit     int    `query:"limit" minimum:"1" maximum:"100" default:"50" doc:"Candidate page size"`
	Offset    int    `query:"offset" minimum:"0" maximum:"10000" doc:"Candidate page offset"`
}

type semanticListCatalogOutput struct {
	Body struct {
		Items      []ItemView `json:"items"`
		NextOffset *int       `json:"nextOffset,omitempty"`
		Narrowed   bool       `json:"narrowed,omitempty"`
	}
}

func (h *SemanticHandler) listCatalog(ctx context.Context, in *semanticListCatalogInput) (*semanticListCatalogOutput, error) {
	org, id, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	for _, value := range []string{in.Cluster, in.Query, in.Source, in.SourceID, in.TrustTier, in.Category, in.Sort} {
		if httpserver.InvalidText(value) {
			return nil, huma.Error400BadRequest("catalog filters contain invalid text")
		}
	}
	page, err := h.svc.ListVisible(ctx, semanticSubject(org, id), org.ID, types.CatalogListOptions{
		Query: in.Query, Source: in.Source, SourceID: in.SourceID, TrustTier: in.TrustTier, Category: in.Category,
		ClusterID: in.Cluster, Sort: in.Sort, Limit: in.Limit, Offset: in.Offset,
	})
	if err != nil {
		return nil, semanticCatalogHTTPError(err, "catalog items not found")
	}
	out := &semanticListCatalogOutput{}
	out.Body.Items = page.Items
	out.Body.NextOffset = page.NextOffset
	out.Body.Narrowed = page.Narrowed
	h.recordActivity(ctx, org, id, "listCatalog")
	return out, nil
}

func (h *SemanticHandler) getItem(ctx context.Context, in *itemPathInput) (*itemOutput, error) {
	return h.getItemOperation(ctx, in, "getCatalogItem")
}

func (h *SemanticHandler) getItemOperation(ctx context.Context, in *itemPathInput, operation string) (*itemOutput, error) {
	org, id, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	item, err := h.svc.GetItem(ctx, semanticSubject(org, id), org.ID, in.Cluster, in.Item)
	if err != nil {
		return nil, semanticCatalogHTTPError(err, "catalog item not found")
	}
	out := &itemOutput{}
	out.Body.Item = *item
	h.recordActivity(ctx, org, id, operation)
	return out, nil
}

func (h *SemanticHandler) setPin(ctx context.Context, in *pinInput) (*struct{}, error) {
	org, id, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	if err := h.svc.SetPin(ctx, semanticSubject(org, id), org.ID, in.Item, in.Body.Version); err != nil {
		if errors.Is(err, ErrItemNotFound) {
			return nil, huma.Error404NotFound("catalog item not found")
		}
		if errors.Is(err, ErrVersionNotFound) {
			return nil, huma.Error400BadRequest(err.Error())
		}
		return nil, huma.Error500InternalServerError("catalog pin failed")
	}
	return nil, nil
}

func (h *SemanticHandler) deletePin(ctx context.Context, in *itemPathInput) (*struct{}, error) {
	org, id, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	return nil, semanticCatalogHTTPError(h.svc.DeletePin(ctx, semanticSubject(org, id), org.ID, in.Item), "catalog item not found")
}

func (h *SemanticHandler) syncCatalog(ctx context.Context, _ *struct{}) (*syncOutput, error) {
	return h.syncKind(ctx, "catalog")
}

func (h *SemanticHandler) syncTemplates(ctx context.Context, _ *struct{}) (*syncOutput, error) {
	return h.syncKind(ctx, "template")
}

func (h *SemanticHandler) syncKind(ctx context.Context, kind string) (*syncOutput, error) {
	org, id, err := h.authorizeSourceOrganization(ctx)
	if err != nil {
		return nil, err
	}
	subject := semanticSubject(org, id)
	synced, syncErr := h.svc.SyncKind(ctx, subject, org.ID, kind)
	if errors.Is(syncErr, ErrSyncNotConfigured) {
		return nil, huma.Error409Conflict(syncErr.Error())
	}
	if syncErr != nil {
		return nil, semanticCatalogHTTPError(syncErr, "catalog source not found")
	}
	states, err := h.svc.ListTrustedSourceStates(ctx, subject, org.ID, kind)
	if err != nil {
		return nil, semanticCatalogHTTPError(err, "catalog source not found")
	}
	out := &syncOutput{}
	out.Body.Synced = synced
	out.Body.Sources = states
	return out, nil
}

func (h *SemanticHandler) listCatalogSources(ctx context.Context, _ *struct{}) (*sourceListOutput, error) {
	return h.listSources(ctx, "catalog")
}

func (h *SemanticHandler) listTemplateSources(ctx context.Context, _ *struct{}) (*sourceListOutput, error) {
	return h.listSources(ctx, "template")
}

func (h *SemanticHandler) listSources(ctx context.Context, kind string) (*sourceListOutput, error) {
	org, id, err := h.authorizeSourceOrganization(ctx)
	if err != nil {
		return nil, err
	}
	states, err := h.svc.ListTrustedSourceStates(ctx, semanticSubject(org, id), org.ID, kind)
	if err != nil {
		return nil, semanticCatalogHTTPError(err, "catalog source not found")
	}
	out := &sourceListOutput{}
	out.Body.Sources = states
	return out, nil
}

func (h *SemanticHandler) getSourceItem(ctx context.Context, in *sourceItemPathInput) (*itemOutput, error) {
	return h.getItemOperation(ctx, &itemPathInput{Org: in.Org, Item: in.Source + "/" + in.Name, Cluster: in.Cluster}, "getSourceCatalogItem")
}

func (h *SemanticHandler) setSourcePin(ctx context.Context, in *sourcePinInput) (*struct{}, error) {
	return h.setPin(ctx, &pinInput{Org: in.Org, Item: in.Source + "/" + in.Name, Body: in.Body})
}

func (h *SemanticHandler) deleteSourcePin(ctx context.Context, in *sourceItemPathInput) (*struct{}, error) {
	return h.deletePin(ctx, &itemPathInput{Org: in.Org, Item: in.Source + "/" + in.Name})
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

func (h *SemanticHandler) authorizeSourceOrganization(ctx context.Context) (*types.Organization, *authn.Identity, error) {
	id := httpserver.IdentityFromContext(ctx)
	if id == nil {
		return nil, nil, huma.Error401Unauthorized("unauthenticated")
	}
	if len(id.Organizations) == 0 {
		return nil, nil, huma.Error403Forbidden("no organization membership")
	}
	return h.authorize(ctx, id.Organizations[0])
}

func semanticSubject(org *types.Organization, id *authn.Identity) authz.Subject {
	return authz.Subject{OrgID: authz.OrgID(org.ID), UserID: id.Subject}
}

func semanticCatalogHTTPError(err error, notFound string) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrSemanticPermissionDenied) {
		return huma.Error403Forbidden("insufficient permissions")
	}
	if errors.Is(err, ErrItemNotFound) {
		return huma.Error404NotFound(notFound)
	}
	return err
}
