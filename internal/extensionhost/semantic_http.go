package extensionhost

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/orgauth"
	"github.com/7K-Inari/inari-server/internal/types"
)

// SemanticHandler is the unregistered ModelV2 extension registry adapter.
type SemanticHandler struct {
	semantic   *SemanticService
	tenants    TenantResolver
	authorizer authz.SemanticAuthorizer
	legacy     *Handler
}

func NewSemanticHandler(svc *Service, tenants TenantResolver, authorizer authz.SemanticAuthorizer, registrationOnly ...bool) (*SemanticHandler, error) {
	if len(registrationOnly) > 1 {
		return nil, errors.New("extensionhost: invalid registration mode")
	}
	if len(registrationOnly) == 1 && registrationOnly[0] {
		return &SemanticHandler{legacy: NewHandler(svc, tenants, nil)}, nil
	}
	semantic, err := NewSemanticService(svc, authorizer)
	if err != nil {
		return nil, err
	}
	return &SemanticHandler{semantic: semantic, tenants: tenants, authorizer: authorizer, legacy: NewHandler(svc, tenants, nil)}, nil
}

func (h *SemanticHandler) WithSessionStore(sessions SessionStore) *SemanticHandler {
	h.legacy.sessions = sessions
	return h
}

func (h *SemanticHandler) WithRemoteEntryFetcher(fetcher *RemoteEntryFetcher) *SemanticHandler {
	h.legacy.fetcher = fetcher
	return h
}

func (h *SemanticHandler) authorize(ctx context.Context, slug string, action authz.Action) (*types.Organization, *authn.Identity, error) {
	return orgauth.AuthorizeSemantic(ctx, h.tenants, h.authorizer, slug, action)
}

func (h *SemanticHandler) subject(org *types.Organization, id *authn.Identity) authz.Subject {
	return authz.Subject{OrgID: authz.OrgID(org.ID), UserID: id.Subject}
}

func (h *SemanticHandler) RegisterRoutes(api huma.API) {
	huma.Register(api, huma.Operation{OperationID: "registerExtension", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/extensions", Summary: "Register a backend extension (pending until handshake verifies)", Security: httpserver.SecurityRequirement()}, h.register)
	huma.Register(api, huma.Operation{OperationID: "listExtensions", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/extensions", Summary: "List extensions", Security: httpserver.SecurityRequirement()}, h.list)
	huma.Register(api, huma.Operation{OperationID: "getExtension", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/extensions/{id}", Summary: "Get an extension", Security: httpserver.SecurityRequirement()}, h.get)
	huma.Register(api, huma.Operation{OperationID: "unregisterExtension", Method: http.MethodDelete, Path: "/api/v1/tenants/{org}/extensions/{id}", Summary: "Unregister an extension", Security: httpserver.SecurityRequirement()}, h.unregister)
	huma.Register(api, huma.Operation{OperationID: "rotateExtensionIdentity", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/extensions/{id}/identity/rotate", Summary: "Rotate the extension's gateway identity secret", Security: httpserver.SecurityRequirement()}, h.rotateIdentity)
	huma.Register(api, huma.Operation{OperationID: "verifyExtension", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/extensions/{id}/verify", Summary: "Run the SDK handshake and mark the extension ready", Security: httpserver.SecurityRequirement()}, h.verify)
	huma.Register(api, huma.Operation{OperationID: "putExtensionSession", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/extensions/{id}/session", Summary: "Store bootstrapped third-party session material for the calling user", Security: httpserver.SecurityRequirement()}, h.putSession)
	huma.Register(api, huma.Operation{OperationID: "deleteExtensionSession", Method: http.MethodDelete, Path: "/api/v1/tenants/{org}/extensions/{id}/session", Summary: "Drop the calling user's third-party session", Security: httpserver.SecurityRequirement()}, h.deleteSession)
	huma.Register(api, huma.Operation{OperationID: "listUiExtensions", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/extensions/ui", Summary: "List UI extensions (Module Federation remotes)", Security: httpserver.SecurityRequirement()}, h.listUi)
	huma.Register(api, huma.Operation{OperationID: "registerUiExtension", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/extensions/ui", Summary: "Register or update a UI extension remote", Security: httpserver.SecurityRequirement()}, h.registerUi)
	huma.Register(api, huma.Operation{OperationID: "unregisterUiExtension", Method: http.MethodDelete, Path: "/api/v1/tenants/{org}/extensions/ui/{name}", Summary: "Unregister a UI extension remote", Security: httpserver.SecurityRequirement()}, h.unregisterUi)
	huma.Register(api, huma.Operation{OperationID: "selfExtensionPermissions", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/authz/self/extensions", Summary: "List the caller's effective extension invoke permissions", Security: httpserver.SecurityRequirement()}, h.selfExtensionPermissions)
}

func (h *SemanticHandler) register(ctx context.Context, in *registerInput) (*extensionOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "extensions.extensions.register")
	if err != nil {
		return nil, err
	}
	extension, credentials, err := h.semantic.svc.Register(ctx, id.Subject, RegisterInput{
		OrgID: org.ID, Name: in.Body.Name, Version: in.Body.Version, Kind: in.Body.Kind, Manifest: in.Body.Manifest, Endpoint: in.Body.Endpoint, Checksum: in.Body.Checksum,
	})
	if err != nil {
		return nil, mapErr(err)
	}
	out := &extensionOutput{}
	out.Body.Extension, out.Body.Credentials = *extension, credentials
	return out, nil
}

type semanticExtensionListInput struct {
	Org    string `path:"org"`
	Limit  int    `query:"limit" minimum:"1" maximum:"100" default:"50"`
	Cursor string `query:"cursor" maxLength:"2048"`
}

type semanticExtensionListOutput struct {
	Body struct {
		Extensions []types.Extension `json:"extensions"`
		NextCursor string            `json:"nextCursor,omitempty"`
	}
}

func (h *SemanticHandler) list(ctx context.Context, in *semanticExtensionListInput) (*semanticExtensionListOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	page, err := h.semantic.List(ctx, h.subject(org, id), org.ID, SemanticListOptions{Limit: in.Limit, Cursor: in.Cursor})
	if errors.Is(err, errSemanticExtensionCursor) {
		return nil, huma.Error400BadRequest("cursor is invalid or does not match the extension query")
	}
	if err != nil {
		return nil, err
	}
	out := &semanticExtensionListOutput{}
	out.Body.Extensions, out.Body.NextCursor = page.Extensions, page.NextCursor
	return out, nil
}

func (h *SemanticHandler) get(ctx context.Context, in *idInput) (*extensionOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	extension, err := h.semantic.CheckExtension(ctx, h.subject(org, id), org.ID, in.ID, "extensions.extensions.read")
	if err != nil {
		return nil, mapErr(err)
	}
	out := &extensionOutput{}
	out.Body.Extension = *extension
	return out, nil
}

func (h *SemanticHandler) unregister(ctx context.Context, in *idInput) (*struct{}, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if _, err := h.semantic.CheckExtension(ctx, h.subject(org, id), org.ID, in.ID, "extensions.extensions.manage"); err != nil {
		return nil, mapErr(err)
	}
	if err := h.semantic.svc.Unregister(ctx, id.Subject, org.ID, in.ID); err != nil {
		return nil, mapErr(err)
	}
	return nil, nil
}

func (h *SemanticHandler) verify(ctx context.Context, in *idInput) (*extensionOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if _, err := h.semantic.CheckExtension(ctx, h.subject(org, id), org.ID, in.ID, "extensions.extensions.manage"); err != nil {
		return nil, mapErr(err)
	}
	extension, err := h.semantic.svc.Verify(ctx, id.Subject, org.ID, in.ID)
	if err != nil {
		return nil, mapErr(err)
	}
	out := &extensionOutput{}
	out.Body.Extension = *extension
	return out, nil
}

func (h *SemanticHandler) rotateIdentity(ctx context.Context, in *idInput) (*rotateIdentityOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if _, err := h.semantic.CheckExtension(ctx, h.subject(org, id), org.ID, in.ID, "extensions.extensions.manage"); err != nil {
		return nil, mapErr(err)
	}
	credentials, err := h.semantic.svc.RotateIdentitySecret(ctx, id.Subject, org.ID, in.ID)
	if err != nil {
		return nil, mapErr(err)
	}
	out := &rotateIdentityOutput{}
	out.Body.Credentials = *credentials
	return out, nil
}

type semanticUIListOutput struct {
	Body struct {
		Extensions []UiExtensionRemote `json:"extensions"`
		NextCursor string              `json:"nextCursor,omitempty"`
	}
}

func (h *SemanticHandler) listUi(ctx context.Context, in *semanticExtensionListInput) (*semanticUIListOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	page, err := h.semantic.List(ctx, h.subject(org, id), org.ID, SemanticListOptions{UIOnly: true, Limit: in.Limit, Cursor: in.Cursor})
	if err != nil {
		return nil, err
	}
	out := &semanticUIListOutput{}
	out.Body.Extensions = []UiExtensionRemote{}
	for i := range page.Extensions {
		out.Body.Extensions = append(out.Body.Extensions, uiRemote(org.Slug, &page.Extensions[i]))
	}
	out.Body.NextCursor = page.NextCursor
	return out, nil
}

func (h *SemanticHandler) registerUi(ctx context.Context, in *registerUiInput) (*uiExtensionOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	invalid := false
	for _, value := range []string{in.Body.Name, in.Body.Version, in.Body.RemoteEntryURL, in.Body.RemoteEntry, in.Body.RemoteEntryOci, in.Body.Checksum, in.Body.Title, in.Body.Description, in.Body.RequiredPermission} {
		invalid = invalid || httpserver.InvalidText(value)
	}
	for _, slot := range in.Body.Slots {
		invalid = invalid || httpserver.InvalidText(slot.Kind) || httpserver.InvalidText(slot.Name)
	}
	if invalid {
		return nil, huma.Error400BadRequest("UI extension contains invalid text")
	}
	subject := h.subject(org, id)
	previous, getErr := h.semantic.svc.GetUi(ctx, org.ID, in.Body.Name)
	if getErr == nil {
		if _, err := h.semantic.CheckExtension(ctx, subject, org.ID, previous.ID, "extensions.extensions.manage"); err != nil {
			return nil, mapErr(err)
		}
		h.legacy.invalidateUiCache(previous)
	} else if errors.Is(getErr, ErrNotFound) {
		if err := h.semantic.CheckOrganization(ctx, subject, org.ID, "extensions.extensions.register"); err != nil {
			return nil, huma.Error403Forbidden("insufficient permissions")
		}
	} else {
		return nil, mapErr(getErr)
	}
	remoteEntry := in.Body.RemoteEntry
	if remoteEntry == "" {
		remoteEntry = in.Body.RemoteEntryURL
	}
	version := in.Body.Version
	if version == "" {
		version = "0.0.0"
	}
	extension, err := h.semantic.svc.RegisterUi(ctx, id.Subject, RegisterUiInput{
		OrgID: org.ID, Name: in.Body.Name, Version: version, RemoteEntry: remoteEntry, RemoteEntryOci: in.Body.RemoteEntryOci,
		Checksum: in.Body.Checksum, Title: in.Body.Title, Description: in.Body.Description, RequiredPermission: in.Body.RequiredPermission,
		Slots: in.Body.Slots, Enabled: in.Body.Enabled, Contracts: in.Body.Contracts,
	})
	if err != nil {
		return nil, mapErr(err)
	}
	out := &uiExtensionOutput{}
	out.Body.Extension = uiRemote(org.Slug, extension)
	return out, nil
}

func (h *SemanticHandler) unregisterUi(ctx context.Context, in *uiNameInput) (*struct{}, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	extension, err := h.semantic.svc.GetUi(ctx, org.ID, in.Name)
	if err != nil {
		return nil, mapErr(err)
	}
	if _, err := h.semantic.CheckExtension(ctx, h.subject(org, id), org.ID, extension.ID, "extensions.extensions.manage"); err != nil {
		return nil, mapErr(err)
	}
	if err := h.semantic.svc.UnregisterUi(ctx, id.Subject, org.ID, in.Name); err != nil {
		return nil, mapErr(err)
	}
	h.legacy.invalidateUiCache(extension)
	return nil, nil
}

func (h *SemanticHandler) selfExtensionPermissions(ctx context.Context, in *listUiInput) (*selfPermissionsOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	out := &selfPermissionsOutput{}
	out.Body.Permissions = []string{}
	options := SemanticListOptions{Action: "extensions.extensions.invoke", Limit: 100}
	for work := 0; ; {
		work += options.Limit
		if work > 1000 {
			return nil, errors.New("extensionhost: self-permission candidate work exceeds 1000")
		}
		page, err := h.semantic.List(ctx, h.subject(org, id), org.ID, options)
		if err != nil {
			return nil, err
		}
		for i := range page.Extensions {
			out.Body.Permissions = append(out.Body.Permissions, "extensions:invoke:"+page.Extensions[i].Name)
		}
		if page.NextCursor == "" {
			break
		}
		options.Cursor = page.NextCursor
	}
	return out, nil
}

func (h *SemanticHandler) putSession(ctx context.Context, in *sessionInput) (*sessionOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if h.legacy.sessions == nil {
		return nil, huma.Error501NotImplemented("extension sessions not configured")
	}
	if strings.TrimSpace(in.Body.SessionMaterial) == "" {
		return nil, huma.Error422UnprocessableEntity("sessionMaterial is required")
	}
	extension, err := h.semantic.CheckExtension(ctx, h.subject(org, id), org.ID, in.ID, "extensions.extensions.invoke")
	if err != nil {
		return nil, mapErr(err)
	}
	provider := sessionProviderFor(extension)
	expiry := sessionExpiry(in.Body.SessionMaterial, in.Body.ExpiresInSeconds)
	material := in.Body.SessionMaterial
	in.Body.SessionMaterial = ""
	if err := h.legacy.sessions.Put(ctx, id.Subject, extension.Name, &UserSession{Provider: provider, Credential: material, Expiry: expiry}); err != nil {
		return nil, mapErr(err)
	}
	out := &sessionOutput{}
	out.Body.Session.ExtensionID, out.Body.Session.State, out.Body.Session.ExpiresAt = extension.ID, "active", &expiry
	return out, nil
}

func (h *SemanticHandler) deleteSession(ctx context.Context, in *sessionPathInput) (*struct{}, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if h.legacy.sessions == nil {
		return nil, huma.Error501NotImplemented("extension sessions not configured")
	}
	extension, err := h.semantic.CheckExtension(ctx, h.subject(org, id), org.ID, in.ID, "extensions.extensions.invoke")
	if err != nil {
		return nil, mapErr(err)
	}
	if err := h.legacy.sessions.Delete(ctx, id.Subject, extension.Name, sessionProviderFor(extension)); err != nil {
		return nil, mapErr(err)
	}
	return &struct{}{}, nil
}
