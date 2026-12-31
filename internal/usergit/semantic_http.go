package usergit

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/httpserver"
)

func (h *SemanticHandler) RegisterRoutes(api huma.API) {
	huma.Register(api, huma.Operation{OperationID: "listGitConnections", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/git-connections", Summary: "List the caller's own git connections (metadata only)", Security: httpserver.SecurityRequirement()}, h.list)
	huma.Register(api, huma.Operation{OperationID: "authorizeGitConnection", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/git-connections/{provider}/authorize", Summary: "Start the git OAuth flow (302 to the provider consent URL; 200 {authorizeUrl} for JSON clients)", Security: httpserver.SecurityRequirement()}, h.authorizeOAuth)
	huma.Register(api, huma.Operation{OperationID: "authorizeGitConnectionGet", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/git-connections/{provider}/authorize", Summary: "Start the git OAuth flow (302 or JSON authorizeUrl, per Accept)", Security: httpserver.SecurityRequirement()}, h.authorizeGet)
	huma.Register(api, huma.Operation{OperationID: "gitConnectionCallback", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/git-connections/{provider}/callback", Summary: "OAuth callback (302 back to the UI)"}, h.legacy.callback)
	huma.Register(api, huma.Operation{OperationID: "disconnectGitConnection", Method: http.MethodDelete, Path: "/api/v1/tenants/{org}/git-connections/{provider}", Summary: "Revoke the provider grant and delete the connection", Security: httpserver.SecurityRequirement()}, h.disconnect)
}

func (h *SemanticHandler) list(ctx context.Context, in *orgPathInput) (*listConnectionsOutput, error) {
	if h.svc == nil {
		return nil, errDisabled
	}
	org, id, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	connections, err := h.svc.List(ctx, org.ID, id.Subject)
	if err != nil {
		return nil, err
	}
	out := &listConnectionsOutput{}
	out.Body.Connections = connections
	names := make([]string, 0, len(h.svc.providers))
	for name := range h.svc.providers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if h.svc.providers[name].Configured() {
			out.Body.Providers = append(out.Body.Providers, ProviderInfo{ID: name, Enabled: true})
		}
	}
	return out, nil
}

func (h *SemanticHandler) authorizeGet(ctx context.Context, in *authorizeGetInput) (*redirectOutput, error) {
	return h.beginAuthorize(ctx, in.Org, in.Provider, "", in.Accept)
}

func (h *SemanticHandler) authorizeOAuth(ctx context.Context, in *authorizeInput) (*redirectOutput, error) {
	return h.beginAuthorize(ctx, in.Org, in.Provider, in.Body.APIBase, in.Accept)
}

func (h *SemanticHandler) beginAuthorize(ctx context.Context, orgSlug, provider, apiBase, accept string) (*redirectOutput, error) {
	if h.svc == nil {
		return nil, errDisabled
	}
	org, id, err := h.authorize(ctx, orgSlug)
	if err != nil {
		return nil, err
	}
	authorizeURL, err := h.svc.BeginAuthorize(ctx, org.ID, id.Subject, provider, apiBase)
	if errors.Is(err, ErrUnknownProvider) {
		return nil, huma.Error404NotFound("unknown git provider")
	}
	if errors.Is(err, ErrProviderNotEnabled) {
		return nil, huma.Error501NotImplemented("git provider not enabled")
	}
	if errors.Is(err, ErrInvalidInput) {
		return nil, huma.Error422UnprocessableEntity(err.Error())
	}
	if err != nil {
		return nil, err
	}
	if strings.Contains(accept, "application/json") {
		return &redirectOutput{Status: http.StatusOK, Body: &authorizeURLBody{AuthorizeURL: authorizeURL}}, nil
	}
	return &redirectOutput{Status: http.StatusFound, Location: authorizeURL}, nil
}

func (h *SemanticHandler) disconnect(ctx context.Context, in *disconnectInput) (*disconnectOutput, error) {
	if h.svc == nil {
		return nil, errDisabled
	}
	org, id, err := h.authorize(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	err = h.svc.Disconnect(ctx, id.Subject, org.ID, id.Subject, in.Provider)
	if errors.Is(err, ErrNotFound) {
		return nil, huma.Error404NotFound("git connection not found")
	}
	if errors.Is(err, ErrUnknownProvider) {
		return nil, huma.Error404NotFound("unknown git provider")
	}
	if errors.Is(err, ErrProviderNotEnabled) {
		return nil, huma.Error501NotImplemented("git provider not enabled")
	}
	if err != nil {
		return nil, err
	}
	return &disconnectOutput{Status: http.StatusNoContent}, nil
}
