package secretstores

import (
	"context"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/orgauth"
	"github.com/7K-Inari/inari-server/internal/types"
)

// SemanticHandler separates tenant ModelV2 checks from platform superuser writes.
type SemanticHandler struct {
	semantic   *SemanticService
	tenants    TenantResolver
	authorizer authz.SemanticAuthorizer
	platform   authz.Authorizer
}

func NewSemanticHandler(svc *Service, tenants TenantResolver, authorizer authz.SemanticAuthorizer, platform authz.Authorizer, registrationOnly ...bool) (*SemanticHandler, error) {
	if len(registrationOnly) > 1 {
		return nil, errors.New("secretstores: invalid registration mode")
	}
	if len(registrationOnly) == 1 && registrationOnly[0] {
		return &SemanticHandler{}, nil
	}
	semantic, err := NewSemanticService(svc, authorizer)
	if err != nil {
		return nil, err
	}
	if platform == nil {
		return nil, errors.New("secretstores: platform checker is required")
	}
	return &SemanticHandler{semantic: semantic, tenants: tenants, authorizer: authorizer, platform: platform}, nil
}

func (h *SemanticHandler) authorize(ctx context.Context, slug string, action authz.Action) (*types.Organization, *authn.Identity, error) {
	return orgauth.AuthorizeSemantic(ctx, h.tenants, h.authorizer, slug, action)
}

func (h *SemanticHandler) subject(org *types.Organization, id *authn.Identity) authz.Subject {
	return authz.Subject{OrgID: authz.OrgID(org.ID), UserID: id.Subject}
}

func (h *SemanticHandler) isSuperuser(ctx context.Context, id *authn.Identity) bool {
	allowed, err := h.platform.Check(ctx, authz.UserObject(id.Subject), authz.RelationSuperuser, authz.ObjectPlatform)
	return err == nil && allowed
}

func (h *SemanticHandler) RegisterRoutes(api huma.API) {
	huma.Register(api, huma.Operation{OperationID: "listSecretStores", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/secret-stores", Summary: "List secret stores (own cluster-scoped plus platform stores)", Security: httpserver.SecurityRequirement()}, h.list)
	huma.Register(api, huma.Operation{OperationID: "createSecretStore", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/secret-stores", Summary: "Register a secret store", Security: httpserver.SecurityRequirement()}, h.create)
	huma.Register(api, huma.Operation{OperationID: "getSecretStore", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/secret-stores/{name}", Summary: "Get one secret store", Security: httpserver.SecurityRequirement()}, h.get)
	huma.Register(api, huma.Operation{OperationID: "updateSecretStore", Method: http.MethodPatch, Path: "/api/v1/tenants/{org}/secret-stores/{name}", Summary: "Update a secret store's targets/provider", Security: httpserver.SecurityRequirement()}, h.update)
	huma.Register(api, huma.Operation{OperationID: "deleteSecretStore", Method: http.MethodDelete, Path: "/api/v1/tenants/{org}/secret-stores/{name}", Summary: "Delete a secret store", Security: httpserver.SecurityRequirement()}, h.delete)
	huma.Register(api, huma.Operation{OperationID: "getSecretStoreStatus", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/secret-stores/{name}/status", Summary: "Delivery status projection for one secret store", Security: httpserver.SecurityRequirement()}, h.status)
}

type semanticSecretStoreListInput struct {
	Org    string `path:"org"`
	Limit  int    `query:"limit" minimum:"1" maximum:"100" default:"50"`
	Cursor string `query:"cursor" maxLength:"2048"`
}

type semanticSecretStoreListOutput struct {
	Body struct {
		Stores     []types.SecretStore `json:"stores"`
		NextCursor string              `json:"nextCursor,omitempty"`
	}
}

func (h *SemanticHandler) list(ctx context.Context, in *semanticSecretStoreListInput) (*semanticSecretStoreListOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	page, err := h.semantic.List(ctx, h.subject(org, id), org.ID, SemanticListOptions{Limit: in.Limit, Cursor: in.Cursor})
	if errors.Is(err, errSemanticSecretStoreCursor) {
		return nil, huma.Error400BadRequest("cursor is invalid or does not match the secret-store query")
	}
	if err != nil {
		return nil, err
	}
	out := &semanticSecretStoreListOutput{}
	out.Body.Stores, out.Body.NextCursor = page.Stores, page.NextCursor
	return out, nil
}

func (h *SemanticHandler) create(ctx context.Context, in *createInput) (*storeOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "secret_stores.manage")
	if err != nil {
		return nil, err
	}
	if in.Body.Scope == types.SecretStoreScopePlatform && !h.isSuperuser(ctx, id) {
		return nil, huma.Error403Forbidden("platform-scoped stores require platform superuser")
	}
	store, err := h.semantic.svc.Create(ctx, "user:"+id.Subject, types.SecretStore{
		OrgID: org.ID, Name: in.Body.Name, Scope: in.Body.Scope, Targets: in.Body.Targets, Provider: in.Body.Provider,
	})
	if errors.Is(err, ErrInvalidInput) {
		return nil, huma.Error422UnprocessableEntity(err.Error())
	}
	if errors.Is(err, ErrConflict) {
		return nil, huma.Error409Conflict("secret store name already exists")
	}
	if err != nil {
		return nil, err
	}
	out := &storeOutput{}
	out.Body.Store = *store
	return out, nil
}

func (h *SemanticHandler) get(ctx context.Context, in *storePathInput) (*storeOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	store, err := h.semantic.CheckStore(ctx, h.subject(org, id), org.ID, in.Name, "secret_stores.read")
	if errors.Is(err, ErrNotFound) {
		return nil, huma.Error404NotFound("secret store not found")
	}
	if err != nil {
		return nil, err
	}
	out := &storeOutput{}
	out.Body.Store = *store
	return out, nil
}

func (h *SemanticHandler) update(ctx context.Context, in *updateInput) (*storeOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	current, err := h.semantic.CheckStore(ctx, h.subject(org, id), org.ID, in.Name, "secret_stores.manage")
	if errors.Is(err, ErrNotFound) {
		return nil, huma.Error404NotFound("secret store not found")
	}
	if err != nil {
		return nil, err
	}
	if current.Scope == types.SecretStoreScopePlatform && !h.isSuperuser(ctx, id) {
		return nil, huma.Error403Forbidden("platform-scoped stores require platform superuser")
	}
	store, err := h.semantic.svc.Update(ctx, "user:"+id.Subject, org.ID, in.Name, in.Body.Targets, in.Body.Provider)
	if errors.Is(err, ErrNotFound) {
		return nil, huma.Error404NotFound("secret store not found")
	}
	if errors.Is(err, ErrInvalidInput) {
		return nil, huma.Error422UnprocessableEntity(err.Error())
	}
	if err != nil {
		return nil, err
	}
	out := &storeOutput{}
	out.Body.Store = *store
	return out, nil
}

func (h *SemanticHandler) delete(ctx context.Context, in *storePathInput) (*struct{}, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	current, err := h.semantic.CheckStore(ctx, h.subject(org, id), org.ID, in.Name, "secret_stores.manage")
	if errors.Is(err, ErrNotFound) {
		return nil, huma.Error404NotFound("secret store not found")
	}
	if err != nil {
		return nil, err
	}
	if current.Scope == types.SecretStoreScopePlatform && !h.isSuperuser(ctx, id) {
		return nil, huma.Error403Forbidden("platform-scoped stores require platform superuser")
	}
	if err := h.semantic.svc.Delete(ctx, "user:"+id.Subject, org.ID, in.Name); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, huma.Error404NotFound("secret store not found")
		}
		return nil, err
	}
	return nil, nil
}

func (h *SemanticHandler) status(ctx context.Context, in *storePathInput) (*statusOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if _, err := h.semantic.CheckStore(ctx, h.subject(org, id), org.ID, in.Name, "secret_stores.read"); errors.Is(err, ErrNotFound) {
		return nil, huma.Error404NotFound("secret store not found")
	} else if err != nil {
		return nil, err
	}
	status, err := h.semantic.svc.Status(ctx, org.ID, in.Name)
	if errors.Is(err, ErrNotFound) {
		return nil, huma.Error404NotFound("secret store not found")
	}
	if err != nil {
		return nil, err
	}
	out := &statusOutput{}
	out.Body.Status = *status
	return out, nil
}
