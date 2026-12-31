package resourcetargets

import (
	"context"
	"errors"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
)

// NewSemanticHandler constructs the unregistered ModelV2 target HTTP adapter.
// Legacy grant routes and raw authorization are deliberately absent.
func NewSemanticHandler(svc *Service, tenants TenantResolver, az authz.SemanticAuthorizer, registrationOnly ...bool) (*Handler, error) {
	if len(registrationOnly) > 1 {
		return nil, errors.New("resourcetargets: invalid registration mode")
	}
	if len(registrationOnly) == 1 && registrationOnly[0] {
		return &Handler{semantic: true}, nil
	}
	if tenants == nil {
		return nil, errors.New("resourcetargets: semantic tenant resolver is required")
	}
	semanticService, err := NewSemanticService(svc, az)
	if err != nil {
		return nil, err
	}
	return &Handler{svc: semanticService, tenants: tenants, semantic: true}, nil
}

func (h *Handler) targetError(err error) error {
	if h.semantic && errors.Is(err, ErrTargetDenied) {
		return huma.Error403Forbidden("insufficient permissions")
	}
	return targetHTTPError(err)
}

type semanticListInput struct {
	Org                string `path:"org"`
	Capability         string `query:"capability"`
	Action             string `query:"action" enum:"view,use,provision"`
	ResourceKind       string `query:"resourceKind"`
	ResourceID         string `query:"resourceId"`
	IncludeUnavailable bool   `query:"includeUnavailable"`
	Limit              int    `query:"limit" minimum:"1" maximum:"100"`
	Cursor             string `query:"cursor" maxLength:"2048"`
}

type semanticListOutput struct {
	Body struct {
		Targets    []Target `json:"targets"`
		NextCursor string   `json:"nextCursor,omitempty"`
	}
}

func (h *Handler) listSemantic(ctx context.Context, in *semanticListInput) (*semanticListOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, false)
	if err != nil {
		return nil, err
	}
	for _, value := range []string{in.Capability, in.Action, in.ResourceKind, in.ResourceID} {
		if httpserver.InvalidText(value) {
			return nil, huma.Error400BadRequest("resource-target filters contain invalid text")
		}
	}
	cursor, err := decodeTargetCursor(in.Cursor)
	if err != nil {
		return nil, huma.Error400BadRequest("invalid resource-target cursor")
	}
	filter := ListFilter{Capability: in.Capability, Action: Action(in.Action), IncludeUnavailable: in.IncludeUnavailable, Limit: in.Limit, Cursor: cursor}
	if in.ResourceKind != "" || in.ResourceID != "" {
		filter.ResourceRef = &TargetResourceRef{Kind: in.ResourceKind, ID: in.ResourceID}
	}
	page, err := h.svc.ListPage(ctx, org.ID, id.Subject, filter)
	if err != nil {
		return nil, h.targetError(err)
	}
	out := &semanticListOutput{}
	out.Body.Targets = page.Targets
	out.Body.NextCursor, err = encodeTargetCursor(page.NextCursor)
	if err != nil {
		return nil, err
	}
	return out, nil
}
