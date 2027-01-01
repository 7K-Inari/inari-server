package adoption

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/7K-Inari/inari-server/internal/httpserver"
)

type AdoptionApplication interface {
	Snapshot(ctx context.Context, scope, orgID string, window Window) (AdoptionView, error)
	ListOrganizationSnapshots(ctx context.Context, window Window, after string, limit int) ([]OrganizationAdoptionView, string, error)
	DORA(ctx context.Context, scope, orgID, month string) (DORAView, error)
}

type LoginApplication interface {
	RecordLogin(ctx context.Context, event LoginEvent) (bool, error)
}

type Handler struct {
	service AdoptionApplication
	logins  LoginApplication
	auth    Authorization
}

func NewHandler(service AdoptionApplication, logins LoginApplication, auth Authorization) *Handler {
	return &Handler{service: service, logins: logins, auth: auth}
}

func (h *Handler) RegisterRoutes(api huma.API) {
	huma.Register(api, huma.Operation{OperationID: "getOrganizationAdoption", Method: http.MethodGet,
		Path: "/api/v1/tenants/{org}/adoption", Summary: "Organization adoption aggregates", Security: httpserver.SecurityRequirement(),
		Errors: []int{400, 401, 403, 404}}, h.organization)
	huma.Register(api, huma.Operation{OperationID: "getOrganizationAdoptionDORA", Method: http.MethodGet,
		Path: "/api/v1/tenants/{org}/adoption/dora", Summary: "Organization reviewed monthly DORA results", Security: httpserver.SecurityRequirement(),
		Errors: []int{400, 401, 403, 404}}, h.organizationDORA)
	huma.Register(api, huma.Operation{OperationID: "recordAdoptionLogin", Method: http.MethodPost,
		Path: "/api/v1/tenants/{org}/adoption/activity-events/login", Summary: "Record one authenticated login event", Security: httpserver.SecurityRequirement(),
		MaxBodyBytes: 1024, Errors: []int{400, 401, 403, 404, 409, 413, 429, 503}}, h.login)
	huma.Register(api, huma.Operation{OperationID: "getPlatformAdoption", Method: http.MethodGet,
		Path: "/api/v1/platform/adoption", Summary: "Instance-wide adoption aggregates", Security: httpserver.SecurityRequirement(),
		Errors: []int{400, 401, 403}}, h.platform)
	huma.Register(api, huma.Operation{OperationID: "listPlatformAdoptionOrganizations", Method: http.MethodGet,
		Path: "/api/v1/platform/adoption/organizations", Summary: "Per-organization adoption aggregates", Security: httpserver.SecurityRequirement(),
		Errors: []int{400, 401, 403}}, h.platformOrganizations)
	huma.Register(api, huma.Operation{OperationID: "getPlatformAdoptionDORA", Method: http.MethodGet,
		Path: "/api/v1/platform/adoption/dora", Summary: "Instance reviewed monthly DORA results", Security: httpserver.SecurityRequirement(),
		Errors: []int{400, 401, 403}}, h.platformDORA)
}

type windowInput struct {
	Window string `query:"window" enum:"24h,7d,30d" default:"24h"`
}
type organizationWindowInput struct {
	Org    string `path:"org"`
	Window string `query:"window" enum:"24h,7d,30d" default:"24h"`
}
type adoptionOutput struct{ Body AdoptionView }

func (h *Handler) organization(ctx context.Context, in *organizationWindowInput) (*adoptionOutput, error) {
	org, _, err := h.auth.AuthorizeOrganization(ctx, in.Org, "analytics.read")
	if err != nil {
		return nil, err
	}
	view, err := h.service.Snapshot(ctx, ScopeOrganization, org.ID, Window(in.Window))
	if err != nil {
		return nil, err
	}
	return &adoptionOutput{Body: view}, nil
}

func (h *Handler) platform(ctx context.Context, in *windowInput) (*adoptionOutput, error) {
	if _, err := h.auth.AuthorizePlatform(ctx); err != nil {
		return nil, err
	}
	view, err := h.service.Snapshot(ctx, ScopeInstance, "", Window(in.Window))
	if err != nil {
		return nil, err
	}
	return &adoptionOutput{Body: view}, nil
}

type doraInput struct {
	Month string `query:"month" minLength:"7" maxLength:"7"`
}
type organizationDORAInput struct {
	Org   string `path:"org"`
	Month string `query:"month" minLength:"7" maxLength:"7"`
}
type doraOutput struct{ Body DORAView }

func (h *Handler) organizationDORA(ctx context.Context, in *organizationDORAInput) (*doraOutput, error) {
	org, _, err := h.auth.AuthorizeOrganization(ctx, in.Org, "analytics.read")
	if err != nil {
		return nil, err
	}
	view, err := h.service.DORA(ctx, ScopeOrganization, org.ID, in.Month)
	if err != nil {
		return nil, huma.Error400BadRequest("invalid DORA month")
	}
	return &doraOutput{Body: view}, nil
}

func (h *Handler) platformDORA(ctx context.Context, in *doraInput) (*doraOutput, error) {
	if _, err := h.auth.AuthorizePlatform(ctx); err != nil {
		return nil, err
	}
	view, err := h.service.DORA(ctx, ScopeInstance, "", in.Month)
	if err != nil {
		return nil, huma.Error400BadRequest("invalid DORA month")
	}
	return &doraOutput{Body: view}, nil
}

type loginInput struct {
	Org  string `path:"org"`
	Body struct {
		Version string   `json:"version" enum:"v1"`
		EventID string   `json:"eventId" format:"uuid"`
		_       struct{} `json:"-" additionalProperties:"false"`
	}
}
type loginOutput struct {
	Body struct {
		Replayed bool `json:"replayed"`
	}
}

func (h *Handler) login(ctx context.Context, in *loginInput) (*loginOutput, error) {
	org, identity, err := h.auth.AuthorizeOrganization(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	eventID, err := uuid.Parse(in.Body.EventID)
	if err != nil || eventID == uuid.Nil {
		return nil, huma.Error400BadRequest("eventId must be a non-nil UUID")
	}
	if h.logins == nil {
		return nil, huma.Error503ServiceUnavailable("login recording is unavailable")
	}
	replayed, err := h.logins.RecordLogin(ctx, LoginEvent{
		OrgID: org.ID, ActorSubject: identity.Subject, ActorClass: identity.ActorClass,
		EventID: eventID, ContractVersion: in.Body.Version,
	})
	switch {
	case errors.Is(err, ErrLoginConflict):
		return nil, huma.Error409Conflict("login event ID conflicts with its receipt")
	case errors.Is(err, ErrLoginRateLimited):
		return nil, huma.Error429TooManyRequests("login event rate limit exceeded")
	case errors.Is(err, ErrLoginActorExcluded):
		return nil, huma.Error403Forbidden("machine identities cannot record logins")
	case errors.Is(err, ErrLoginActorUnavailable):
		return nil, huma.Error503ServiceUnavailable("login actor provenance is unavailable")
	case err != nil:
		return nil, err
	}
	out := &loginOutput{}
	out.Body.Replayed = replayed
	return out, nil
}

type platformOrganizationsInput struct {
	Window string `query:"window" enum:"24h,7d,30d" default:"24h"`
	Cursor string `query:"cursor" maxLength:"2048"`
	Limit  int    `query:"limit" minimum:"1" maximum:"100" default:"25"`
}
type platformOrganizationsOutput struct {
	Body struct {
		Items      []OrganizationAdoptionView `json:"items"`
		NextCursor string                     `json:"nextCursor,omitempty"`
	}
}

func (h *Handler) platformOrganizations(ctx context.Context, in *platformOrganizationsInput) (*platformOrganizationsOutput, error) {
	if _, err := h.auth.AuthorizePlatform(ctx); err != nil {
		return nil, err
	}
	after, err := decodeAnalyticsCursor(in.Cursor, Window(in.Window))
	if err != nil {
		return nil, huma.Error400BadRequest("invalid organization cursor")
	}
	items, next, err := h.service.ListOrganizationSnapshots(ctx, Window(in.Window), after, in.Limit)
	if err != nil {
		return nil, err
	}
	out := &platformOrganizationsOutput{}
	out.Body.Items = items
	out.Body.NextCursor = encodeAnalyticsCursor(Window(in.Window), next)
	return out, nil
}

type analyticsCursor struct {
	Version int    `json:"v"`
	Window  Window `json:"window"`
	After   string `json:"after"`
}

func encodeAnalyticsCursor(window Window, value string) string {
	if value == "" {
		return ""
	}
	raw, _ := json.Marshal(analyticsCursor{Version: 1, Window: window, After: value})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeAnalyticsCursor(value string, window Window) (string, error) {
	if value == "" {
		return "", nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return "", fmt.Errorf("invalid analytics cursor")
	}
	decoder := json.NewDecoder(strings.NewReader(string(decoded)))
	decoder.DisallowUnknownFields()
	var cursor analyticsCursor
	if err := decoder.Decode(&cursor); err != nil {
		return "", fmt.Errorf("invalid analytics cursor")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("invalid analytics cursor")
	}
	if cursor.Version != 1 || cursor.Window != window || cursor.After == "" || strings.ContainsAny(cursor.After, "\x00\r\n\t") {
		return "", fmt.Errorf("invalid analytics cursor")
	}
	if _, err := window.Duration(); err != nil {
		return "", fmt.Errorf("invalid analytics cursor")
	}
	return cursor.After, nil
}
