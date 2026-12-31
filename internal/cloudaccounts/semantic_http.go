package cloudaccounts

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/orgauth"
	"github.com/7K-Inari/inari-server/internal/types"
)

// SemanticHandler is the unregistered ModelV2 cloud-account REST adapter.
type SemanticHandler struct {
	semantic   *SemanticService
	tenants    TenantResolver
	clusters   ClusterResolver
	authorizer authz.SemanticAuthorizer
}

func NewSemanticHandler(svc *Service, tenants TenantResolver, clusters ClusterResolver, authorizer authz.SemanticAuthorizer, registrationOnly ...bool) (*SemanticHandler, error) {
	if len(registrationOnly) > 1 {
		return nil, errors.New("cloudaccounts: invalid registration mode")
	}
	if len(registrationOnly) == 1 && registrationOnly[0] {
		return &SemanticHandler{}, nil
	}
	semantic, err := NewSemanticService(svc, authorizer)
	if err != nil {
		return nil, err
	}
	return &SemanticHandler{semantic: semantic, tenants: tenants, clusters: clusters, authorizer: authorizer}, nil
}

func (h *SemanticHandler) authorize(ctx context.Context, slug string, action authz.Action) (*types.Organization, *authn.Identity, error) {
	return orgauth.AuthorizeSemantic(ctx, h.tenants, h.authorizer, slug, action)
}

func semanticAccountSubject(org *types.Organization, id *authn.Identity) authz.Subject {
	return authz.Subject{OrgID: authz.OrgID(org.ID), UserID: id.Subject}
}

func (h *SemanticHandler) RegisterRoutes(api huma.API) {
	huma.Register(api, huma.Operation{OperationID: "registerCloudAccount", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/cloud-accounts", Summary: "Register a cloud account (role ARN + external ID, never keys)", Security: httpserver.SecurityRequirement()}, h.register)
	huma.Register(api, huma.Operation{OperationID: "listCloudAccounts", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/cloud-accounts", Summary: "List cloud accounts of a tenant", Security: httpserver.SecurityRequirement()}, h.list)
	huma.Register(api, huma.Operation{OperationID: "getCloudAccount", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/cloud-accounts/{id}", Summary: "Get a cloud account", Security: httpserver.SecurityRequirement()}, h.get)
	huma.Register(api, huma.Operation{OperationID: "validateCloudAccount", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/cloud-accounts/{id}/validate", Summary: "Run the STS AssumeRole dry-run against the registered role", Security: httpserver.SecurityRequirement()}, h.validate)
	huma.Register(api, huma.Operation{OperationID: "deregisterCloudAccount", Method: http.MethodDelete, Path: "/api/v1/tenants/{org}/cloud-accounts/{id}", Summary: "Delete the control-plane record (AWS-side role deletion is tenant-owned)", Security: httpserver.SecurityRequirement()}, h.deregister)
	huma.Register(api, huma.Operation{OperationID: "renderCloudAccountProviderConfig", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/cloud-accounts/{id}/providerconfig", Summary: "Render the Crossplane ProviderConfig manifest for a cluster", Security: httpserver.SecurityRequirement()}, h.providerConfig)
}

func (h *SemanticHandler) register(ctx context.Context, in *registerInput) (*accountOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "cloud_accounts.register")
	if err != nil {
		return nil, err
	}
	account, err := h.semantic.svc.Register(ctx, id.Subject, org.ID, RegisterInput{
		Provider: in.Body.Provider, AccountID: in.Body.AccountID, RoleARN: in.Body.RoleARN,
		ExternalID: in.Body.ExternalID, IssuerURL: in.Body.IssuerURL, RunContext: in.Body.RunContext,
	})
	if errors.Is(err, ErrInvalidInput) {
		return nil, huma.Error422UnprocessableEntity(err.Error())
	}
	if errors.Is(err, ErrAlreadyRegistered) {
		return nil, huma.Error409Conflict("cloud account already registered for this tenant")
	}
	if err != nil {
		return nil, err
	}
	out := &accountOutput{}
	out.Body.Account = *account
	return out, nil
}

type semanticAccountListInput struct {
	Org    string `path:"org"`
	Limit  int    `query:"limit" minimum:"1" maximum:"100" default:"50"`
	Cursor string `query:"cursor" maxLength:"2048"`
}

type semanticAccountListOutput struct {
	Body struct {
		Accounts   []types.CloudAccount `json:"accounts"`
		NextCursor string               `json:"nextCursor,omitempty"`
	}
}

func (h *SemanticHandler) list(ctx context.Context, in *semanticAccountListInput) (*semanticAccountListOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	page, err := h.semantic.List(ctx, semanticAccountSubject(org, id), org.ID, SemanticListOptions{Limit: in.Limit, Cursor: in.Cursor})
	if errors.Is(err, errSemanticAccountCursor) {
		return nil, huma.Error400BadRequest("cursor is invalid or does not match the cloud-account query")
	}
	if err != nil {
		return nil, err
	}
	out := &semanticAccountListOutput{}
	out.Body.Accounts, out.Body.NextCursor = page.Accounts, page.NextCursor
	return out, nil
}

func (h *SemanticHandler) get(ctx context.Context, in *accountPathInput) (*accountOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	account, err := h.semantic.CheckAccount(ctx, semanticAccountSubject(org, id), org.ID, in.ID, "cloud_accounts.read")
	if errors.Is(err, ErrNotFound) {
		return nil, huma.Error404NotFound("cloud account not found")
	}
	if err != nil {
		return nil, err
	}
	out := &accountOutput{}
	out.Body.Account = *account
	return out, nil
}

func (h *SemanticHandler) validate(ctx context.Context, in *accountPathInput) (*accountOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if _, err := h.semantic.CheckAccount(ctx, semanticAccountSubject(org, id), org.ID, in.ID, "cloud_accounts.manage"); errors.Is(err, ErrNotFound) {
		return nil, huma.Error404NotFound("cloud account not found")
	} else if err != nil {
		return nil, err
	}
	account, err := h.semantic.svc.Validate(ctx, id.Subject, org.ID, in.ID)
	if errors.Is(err, ErrNotFound) {
		return nil, huma.Error404NotFound("cloud account not found")
	}
	if errors.Is(err, ErrValidationUnavailable) {
		return nil, huma.Error409Conflict("sts validation unavailable: platform has no AWS token source")
	}
	if err != nil {
		return nil, err
	}
	out := &accountOutput{}
	out.Body.Account = *account
	return out, nil
}

func (h *SemanticHandler) deregister(ctx context.Context, in *accountPathInput) (*struct{}, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if _, err := h.semantic.CheckAccount(ctx, semanticAccountSubject(org, id), org.ID, in.ID, "cloud_accounts.manage"); errors.Is(err, ErrNotFound) {
		return nil, huma.Error404NotFound("cloud account not found")
	} else if err != nil {
		return nil, err
	}
	if err := h.semantic.svc.Deregister(ctx, id.Subject, org.ID, in.ID); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, huma.Error404NotFound("cloud account not found")
		}
		return nil, err
	}
	return nil, nil
}

func (h *SemanticHandler) providerConfig(ctx context.Context, in *providerConfigInput) (*manifestOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	subject := semanticAccountSubject(org, id)
	account, err := h.semantic.CheckAccount(ctx, subject, org.ID, in.ID, "cloud_accounts.read")
	if errors.Is(err, ErrNotFound) {
		return nil, huma.Error404NotFound("cloud account not found")
	}
	if err != nil {
		return nil, err
	}
	if account.State != types.CloudAccountStateActive {
		return nil, huma.Error422UnprocessableEntity(fmt.Sprintf("cloud account is %s; validate the trust before materializing a ProviderConfig", account.State))
	}
	if h.clusters == nil {
		return nil, huma.Error501NotImplemented("cluster resolver not configured")
	}
	if err := h.semantic.CheckCluster(ctx, subject, org.ID, in.ClusterID); err != nil {
		return nil, huma.Error404NotFound("cluster not found")
	}
	cluster, err := h.clusters.GetCluster(ctx, in.ClusterID)
	if err != nil || cluster.OrgID != org.ID {
		return nil, huma.Error404NotFound("cluster not found")
	}
	manifest, err := RenderProviderConfig(account, cluster)
	if err != nil {
		return nil, huma.Error422UnprocessableEntity(err.Error())
	}
	return &manifestOutput{ContentType: "application/yaml", Body: manifest}, nil
}
