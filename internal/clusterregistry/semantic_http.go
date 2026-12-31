package clusterregistry

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/types"
)

// NewSemanticHandler constructs the unregistered ModelV2 cluster adapter and
// composes the IAM-owned native grant application.
func NewSemanticHandler(svc *Service, tenants TenantResolver, az authz.SemanticAuthorizer, grants ClusterAccessApplication, registrationOnly ...bool) (*Handler, error) {
	if len(registrationOnly) > 1 {
		return nil, errors.New("clusterregistry: invalid registration mode")
	}
	if len(registrationOnly) == 1 && registrationOnly[0] {
		return &Handler{semantic: true}, nil
	}
	if svc == nil || svc.db == nil || svc.store == nil || tenants == nil || az == nil || grants == nil {
		return nil, errors.New("clusterregistry: semantic handler dependencies are required")
	}
	clone := *svc
	clone.semanticAuthz = az
	clone.grantProposals = grants
	access := &semanticClusterAccess{svc: &clone, tenants: tenants, authz: az, getCluster: clone.GetCluster}
	return &Handler{svc: &clone, tenants: tenants, access: access, semantic: true, grants: grants}, nil
}

// WithCapabilitiesLister preserves the live discovery read seam while access
// checks remain semantic. It is safe during offline route registration.
func (h *Handler) WithCapabilitiesLister(caps CapabilitiesLister) *Handler {
	h.caps = caps
	return h
}

func encodeClusterCursor(cursor *ClusterCursor) (string, error) {
	if cursor == nil {
		return "", nil
	}
	if cursor.ID == "" || cursor.CreatedAt.IsZero() || strings.Contains(cursor.ID, "\n") {
		return "", errors.New("clusterregistry: invalid cluster cursor")
	}
	value := cursor.CreatedAt.UTC().Format(time.RFC3339Nano) + "\n" + cursor.ID
	return base64.RawURLEncoding.EncodeToString([]byte(value)), nil
}

func decodeClusterCursor(value string) (*ClusterCursor, error) {
	if value == "" {
		return nil, nil
	}
	if len(value) > 2048 {
		return nil, errors.New("clusterregistry: cursor is too long")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("clusterregistry: invalid cursor: %w", err)
	}
	parts := strings.Split(string(decoded), "\n")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil, errors.New("clusterregistry: invalid cursor")
	}
	createdAt, err := time.Parse(time.RFC3339Nano, parts[0])
	if err != nil {
		return nil, fmt.Errorf("clusterregistry: invalid cursor timestamp: %w", err)
	}
	return &ClusterCursor{CreatedAt: createdAt, ID: parts[1]}, nil
}

type semanticClusterListInput struct {
	Org    string `path:"org"`
	Limit  int    `query:"limit" minimum:"1" maximum:"100"`
	Cursor string `query:"cursor" maxLength:"2048"`
}

type semanticClusterListOutput struct {
	Body struct {
		Clusters   []types.Cluster `json:"clusters"`
		NextCursor string          `json:"nextCursor,omitempty"`
	}
}

func (h *Handler) listClustersSemantic(ctx context.Context, in *semanticClusterListInput) (*semanticClusterListOutput, error) {
	org, id, err := h.access.List(ctx, in.Org)
	if err != nil {
		return nil, err
	}
	cursor, err := decodeClusterCursor(in.Cursor)
	if err != nil {
		return nil, huma.Error400BadRequest("invalid cluster cursor")
	}
	page, err := h.svc.ListClusterPage(ctx, org.ID, id.Subject, cursor, in.Limit)
	if err != nil {
		return nil, err
	}
	for index := range page.Clusters {
		h.enrichAgentCompat(&page.Clusters[index])
	}
	out := &semanticClusterListOutput{}
	out.Body.Clusters = page.Clusters
	out.Body.NextCursor, err = encodeClusterCursor(page.NextCursor)
	if err != nil {
		return nil, err
	}
	return out, nil
}

type clusterAccessGrantListInput struct {
	Org string `path:"org"`
	ID  string `path:"id"`
}

type clusterAccessGrantListOutput struct {
	Body struct {
		Grants []iam.ClusterAccessGrant `json:"grants"`
	}
}

type clusterAccessGrantInput struct {
	Org     string `path:"org"`
	ID      string `path:"id"`
	GrantID string `path:"grantId"`
	Body    struct {
		Revision int64 `json:"revision" minimum:"1"`
	}
}

type clusterAccessGrantOutput struct {
	Body struct {
		Grant iam.ClusterAccessGrant `json:"grant"`
	}
}

type adjustClusterAccessGrantInput struct {
	Org     string `path:"org"`
	ID      string `path:"id"`
	GrantID string `path:"grantId"`
	Body    struct {
		Profile  iam.ClusterAccessProfile `json:"profile" enum:"admin,operator,editor,viewer"`
		Revision int64                    `json:"revision" minimum:"1"`
	}
}

func (h *Handler) registerSemanticGrantRoutes(api huma.API) {
	huma.Register(api, huma.Operation{OperationID: "listClusterAccessGrants", Method: http.MethodGet,
		Path: "/api/v1/tenants/{org}/clusters/{id}/access-grants", Summary: "Review native ClusterAccessGrants", Security: httpserver.SecurityRequirement()}, h.listAccessGrants)
	huma.Register(api, huma.Operation{OperationID: "adjustClusterAccessGrant", Method: http.MethodPatch,
		Path: "/api/v1/tenants/{org}/clusters/{id}/access-grants/{grantId}", Summary: "Adjust a proposed ClusterAccessGrant", Security: httpserver.SecurityRequirement()}, h.adjustAccessGrant)
	huma.Register(api, huma.Operation{OperationID: "confirmClusterAccessGrant", Method: http.MethodPost,
		Path: "/api/v1/tenants/{org}/clusters/{id}/access-grants/{grantId}/confirm", Summary: "Confirm a reviewed ClusterAccessGrant", Security: httpserver.SecurityRequirement()}, h.confirmAccessGrant)
	huma.Register(api, huma.Operation{OperationID: "deactivateClusterAccessGrant", Method: http.MethodDelete,
		Path: "/api/v1/tenants/{org}/clusters/{id}/access-grants/{grantId}", Summary: "Deactivate a ClusterAccessGrant", Security: httpserver.SecurityRequirement()}, h.deactivateAccessGrant)
}

func (h *Handler) listAccessGrants(ctx context.Context, in *clusterAccessGrantListInput) (*clusterAccessGrantListOutput, error) {
	org, _, err := h.access.Review(ctx, in.Org, in.ID)
	if err != nil {
		return nil, err
	}
	grants, err := h.grants.ListClusterAccessGrants(ctx, org.ID, in.ID)
	if err != nil {
		return nil, clusterGrantError(err)
	}
	out := &clusterAccessGrantListOutput{}
	out.Body.Grants = grants
	return out, nil
}

func (h *Handler) adjustAccessGrant(ctx context.Context, in *adjustClusterAccessGrantInput) (*clusterAccessGrantOutput, error) {
	org, id, err := h.access.Manage(ctx, in.Org, in.ID)
	if err != nil {
		return nil, err
	}
	if err := h.requireGrantCluster(ctx, org.ID, in.ID, in.GrantID); err != nil {
		return nil, err
	}
	grant, err := h.grants.AdjustClusterAccessGrant(ctx, org.ID, in.GrantID, in.Body.Profile, in.Body.Revision, id.Subject)
	if err != nil {
		return nil, clusterGrantError(err)
	}
	out := &clusterAccessGrantOutput{}
	out.Body.Grant = grant
	return out, nil
}

func (h *Handler) confirmAccessGrant(ctx context.Context, in *clusterAccessGrantInput) (*clusterAccessGrantOutput, error) {
	org, id, err := h.access.Confirm(ctx, in.Org, in.ID)
	if err != nil {
		return nil, err
	}
	if err := h.requireGrantCluster(ctx, org.ID, in.ID, in.GrantID); err != nil {
		return nil, err
	}
	grant, err := h.grants.ConfirmClusterAccessGrant(ctx, org.ID, in.GrantID, in.Body.Revision, id.Subject)
	if err != nil {
		return nil, clusterGrantError(err)
	}
	out := &clusterAccessGrantOutput{}
	out.Body.Grant = grant
	return out, nil
}

func (h *Handler) deactivateAccessGrant(ctx context.Context, in *clusterAccessGrantInput) (*clusterAccessGrantOutput, error) {
	org, id, err := h.access.Manage(ctx, in.Org, in.ID)
	if err != nil {
		return nil, err
	}
	if err := h.requireGrantCluster(ctx, org.ID, in.ID, in.GrantID); err != nil {
		return nil, err
	}
	grant, err := h.grants.DeactivateClusterAccessGrant(ctx, org.ID, in.GrantID, in.Body.Revision, id.Subject)
	if err != nil {
		return nil, clusterGrantError(err)
	}
	out := &clusterAccessGrantOutput{}
	out.Body.Grant = grant
	return out, nil
}

func (h *Handler) requireGrantCluster(ctx context.Context, orgID, clusterID, grantID string) error {
	grants, err := h.grants.ListClusterAccessGrants(ctx, orgID, clusterID)
	if err != nil {
		return clusterGrantError(err)
	}
	for _, grant := range grants {
		if grant.ID == grantID {
			return nil
		}
	}
	return huma.Error404NotFound("cluster access grant not found")
}

func clusterGrantError(err error) error {
	if err == nil {
		return nil
	}
	var validation *iam.ValidationError
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return huma.Error404NotFound("cluster access grant not found")
	case errors.Is(err, iam.ErrStaleRevision), errors.Is(err, iam.ErrConflict), errors.Is(err, iam.ErrInactiveSubject):
		return huma.Error409Conflict(err.Error())
	case errors.Is(err, iam.ErrInvalidReference), errors.As(err, &validation):
		return huma.Error422UnprocessableEntity(err.Error())
	default:
		return err
	}
}
