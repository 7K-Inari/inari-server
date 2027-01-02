package rice

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/7K-Inari/inari-server/internal/adoption"
	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	serverTypes "github.com/7K-Inari/inari-server/internal/types"
)

type proposalStore interface {
	Create(ctx context.Context, input CreateInput) (Proposal, error)
	Get(ctx context.Context, ownerScope, orgID string, id uuid.UUID) (Proposal, error)
	ListPage(ctx context.Context, ownerScope, orgID, status, after string, limit int) ([]Proposal, string, error)
	ProposalOwner(ctx context.Context, id uuid.UUID) (string, string, error)
	UpdateDraft(ctx context.Context, ownerScope, orgID string, id uuid.UUID, expected int64, title, description, actor string) (Proposal, error)
	RefreshReach(ctx context.Context, ownerScope, orgID string, id uuid.UUID, expected int64, population string, window adoption.Window, actor string) (Proposal, error)
	UpdateScores(ctx context.Context, ownerScope, orgID string, id uuid.UUID, expected int64, impact float64, confidence int, effort float64, actor string) (Proposal, error)
	Finalize(ctx context.Context, ownerScope, orgID string, id uuid.UUID, expected int64, actor string) (Proposal, error)
	RevisionsPage(ctx context.Context, ownerScope, orgID string, id uuid.UUID, after int64, limit int) ([]Revision, string, error)
}

type handlerAuthorization interface {
	AuthorizeOrganization(ctx context.Context, slug, action string) (*serverTypes.Organization, *authn.Identity, error)
	AuthorizePlatform(ctx context.Context) (*authn.Identity, error)
}

type Handler struct {
	store proposalStore
	auth  handlerAuthorization
}

func NewHandler(store *Store, auth adoption.Authorization) *Handler {
	return &Handler{store: store, auth: auth}
}

func (h *Handler) RegisterRoutes(api huma.API) {
	h.registerOrganizationRoutes(api)
	h.registerPlatformRoutes(api)
}

func (h *Handler) registerOrganizationRoutes(api huma.API) {
	huma.Register(api, huma.Operation{OperationID: "createOrganizationRiceProposal", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/rice-proposals", Summary: "Create an organization RICE draft", Security: httpserver.SecurityRequirement(), Errors: []int{400, 401, 403, 404, 503}}, h.createOrganization)
	huma.Register(api, huma.Operation{OperationID: "listOrganizationRiceProposals", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/rice-proposals", Summary: "List organization RICE proposals", Security: httpserver.SecurityRequirement(), Errors: []int{400, 401, 403, 404}}, h.listOrganization)
	huma.Register(api, huma.Operation{OperationID: "getOrganizationRiceProposal", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/rice-proposals/{id}", Summary: "Get an organization RICE proposal", Security: httpserver.SecurityRequirement(), Errors: []int{400, 401, 403, 404}}, h.getOrganization)
	huma.Register(api, huma.Operation{OperationID: "patchOrganizationRiceProposal", Method: http.MethodPatch, Path: "/api/v1/tenants/{org}/rice-proposals/{id}", Summary: "Edit organization RICE draft metadata", Security: httpserver.SecurityRequirement(), Errors: []int{400, 401, 403, 404, 409}}, h.patchOrganization)
	huma.Register(api, huma.Operation{OperationID: "refreshOrganizationRiceReach", Method: http.MethodPut, Path: "/api/v1/tenants/{org}/rice-proposals/{id}/reach", Summary: "Refresh an immutable Reach snapshot", Security: httpserver.SecurityRequirement(), Errors: []int{400, 401, 403, 404, 409, 503}}, h.reachOrganization)
	huma.Register(api, huma.Operation{OperationID: "updateOrganizationRiceScores", Method: http.MethodPut, Path: "/api/v1/tenants/{org}/rice-proposals/{id}/scores", Summary: "Version manual RICE scores", Security: httpserver.SecurityRequirement(), Errors: []int{400, 401, 403, 404, 409}}, h.scoresOrganization)
	huma.Register(api, huma.Operation{OperationID: "finalizeOrganizationRiceProposal", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/rice-proposals/{id}/finalize", Summary: "Finalize an organization RICE proposal", Security: httpserver.SecurityRequirement(), Errors: []int{400, 401, 403, 404, 409, 422}}, h.finalizeOrganization)
	huma.Register(api, huma.Operation{OperationID: "listOrganizationRiceRevisions", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/rice-proposals/{id}/revisions", Summary: "List immutable RICE revision history", Security: httpserver.SecurityRequirement(), Errors: []int{400, 401, 403, 404}}, h.revisionsOrganization)
}

func (h *Handler) registerPlatformRoutes(api huma.API) {
	huma.Register(api, huma.Operation{OperationID: "createPlatformRiceProposal", Method: http.MethodPost, Path: "/api/v1/platform/rice-proposals", Summary: "Create an instance RICE draft", Security: httpserver.SecurityRequirement(), Errors: []int{400, 401, 403, 503}}, h.createPlatform)
	huma.Register(api, huma.Operation{OperationID: "listPlatformRiceProposals", Method: http.MethodGet, Path: "/api/v1/platform/rice-proposals", Summary: "List and administer all RICE proposals", Security: httpserver.SecurityRequirement(), Errors: []int{400, 401, 403}}, h.listPlatform)
	huma.Register(api, huma.Operation{OperationID: "getPlatformRiceProposal", Method: http.MethodGet, Path: "/api/v1/platform/rice-proposals/{id}", Summary: "Get any RICE proposal", Security: httpserver.SecurityRequirement(), Errors: []int{400, 401, 403, 404}}, h.getPlatform)
	huma.Register(api, huma.Operation{OperationID: "patchPlatformRiceProposal", Method: http.MethodPatch, Path: "/api/v1/platform/rice-proposals/{id}", Summary: "Edit any RICE draft metadata", Security: httpserver.SecurityRequirement(), Errors: []int{400, 401, 403, 404, 409}}, h.patchPlatform)
	huma.Register(api, huma.Operation{OperationID: "refreshPlatformRiceReach", Method: http.MethodPut, Path: "/api/v1/platform/rice-proposals/{id}/reach", Summary: "Refresh any proposal Reach snapshot", Security: httpserver.SecurityRequirement(), Errors: []int{400, 401, 403, 404, 409, 503}}, h.reachPlatform)
	huma.Register(api, huma.Operation{OperationID: "updatePlatformRiceScores", Method: http.MethodPut, Path: "/api/v1/platform/rice-proposals/{id}/scores", Summary: "Version any proposal manual scores", Security: httpserver.SecurityRequirement(), Errors: []int{400, 401, 403, 404, 409}}, h.scoresPlatform)
	huma.Register(api, huma.Operation{OperationID: "finalizePlatformRiceProposal", Method: http.MethodPost, Path: "/api/v1/platform/rice-proposals/{id}/finalize", Summary: "Finalize any RICE proposal", Security: httpserver.SecurityRequirement(), Errors: []int{400, 401, 403, 404, 409, 422}}, h.finalizePlatform)
	huma.Register(api, huma.Operation{OperationID: "listPlatformRiceRevisions", Method: http.MethodGet, Path: "/api/v1/platform/rice-proposals/{id}/revisions", Summary: "List any proposal immutable history", Security: httpserver.SecurityRequirement(), Errors: []int{400, 401, 403, 404}}, h.revisionsPlatform)
}

type createProposalBody struct {
	Title       string `json:"title" minLength:"1" maxLength:"160"`
	Description string `json:"description" maxLength:"4000"`
	Population  string `json:"population" enum:"active_users,active_organizations,active_clusters"`
	Window      string `json:"window" enum:"24h,7d,30d"`
}
type organizationCreateInput struct {
	Org  string `path:"org"`
	Body createProposalBody
}
type platformCreateInput struct{ Body createProposalBody }
type proposalOutput struct {
	Status int
	Body   Proposal
}

func (h *Handler) createOrganization(ctx context.Context, in *organizationCreateInput) (*proposalOutput, error) {
	owner, err := h.organizationOwner(ctx, in.Org, "analytics.rice.draft")
	if err != nil {
		return nil, err
	}
	return h.create(ctx, owner, in.Body)
}
func (h *Handler) createPlatform(ctx context.Context, in *platformCreateInput) (*proposalOutput, error) {
	identity, err := h.auth.AuthorizePlatform(ctx)
	if err != nil {
		return nil, err
	}
	return h.create(ctx, proposalOwner{scope: "instance", actor: identity.Subject}, in.Body)
}
func (h *Handler) create(ctx context.Context, owner proposalOwner, body createProposalBody) (*proposalOutput, error) {
	if httpserver.InvalidText(body.Title) || httpserver.InvalidText(body.Description) {
		return nil, huma.Error400BadRequest("invalid proposal metadata")
	}
	if err := validateMetadata(body.Title, body.Description); err != nil {
		return nil, huma.Error400BadRequest("invalid proposal metadata")
	}
	proposal, err := h.store.Create(ctx, CreateInput{OwnerScope: owner.scope, OrgID: owner.orgID, Title: body.Title,
		Description: body.Description, Population: body.Population, Window: adoption.Window(body.Window), Actor: owner.actor})
	if err != nil {
		return nil, riceHTTPError(err)
	}
	return &proposalOutput{Status: http.StatusCreated, Body: proposal}, nil
}

type organizationListInput struct {
	Org    string `path:"org"`
	Status string `query:"status" enum:"draft,finalized"`
	Cursor string `query:"cursor" maxLength:"2048"`
	Limit  int    `query:"limit" minimum:"1" maximum:"100" default:"25"`
}
type platformListInput struct {
	Org    string `query:"org" maxLength:"512"`
	Status string `query:"status" enum:"draft,finalized"`
	Cursor string `query:"cursor" maxLength:"2048"`
	Limit  int    `query:"limit" minimum:"1" maximum:"100" default:"25"`
}
type proposalListOutput struct {
	Body struct {
		Items      []Proposal `json:"items"`
		NextCursor string     `json:"nextCursor,omitempty"`
	}
}

func (h *Handler) listOrganization(ctx context.Context, in *organizationListInput) (*proposalListOutput, error) {
	owner, err := h.organizationOwner(ctx, in.Org, "analytics.read")
	if err != nil {
		return nil, err
	}
	return h.list(ctx, owner.scope, owner.orgID, in.Status, in.Cursor, in.Limit)
}
func (h *Handler) listPlatform(ctx context.Context, in *platformListInput) (*proposalListOutput, error) {
	if _, err := h.auth.AuthorizePlatform(ctx); err != nil {
		return nil, err
	}
	scope := ""
	if in.Org != "" {
		scope = "organization"
	}
	return h.list(ctx, scope, in.Org, in.Status, in.Cursor, in.Limit)
}
func (h *Handler) list(ctx context.Context, scope, orgID, status, cursor string, limit int) (*proposalListOutput, error) {
	after, err := decodeRiceListCursor(cursor, scope, orgID, status)
	if err != nil {
		return nil, huma.Error400BadRequest("invalid proposal list query")
	}
	items, next, err := h.store.ListPage(ctx, scope, orgID, status, after, limit)
	if errors.Is(err, ErrInvalidListQuery) {
		return nil, huma.Error400BadRequest("invalid proposal list query")
	}
	if err != nil {
		return nil, err
	}
	out := &proposalListOutput{}
	out.Body.Items = items
	out.Body.NextCursor = encodeRiceListCursor(scope, orgID, status, next)
	return out, nil
}

type riceListCursor struct {
	Version    int    `json:"v"`
	OwnerScope string `json:"scope"`
	OrgID      string `json:"orgId,omitempty"`
	Status     string `json:"status,omitempty"`
	After      string `json:"after"`
}

func encodeRiceListCursor(scope, orgID, status, after string) string {
	if after == "" {
		return ""
	}
	raw, _ := json.Marshal(riceListCursor{Version: 1, OwnerScope: scope, OrgID: orgID, Status: status, After: after})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeRiceListCursor(value, scope, orgID, status string) (string, error) {
	if value == "" {
		return "", nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return "", ErrInvalidListQuery
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	var cursor riceListCursor
	if err := decoder.Decode(&cursor); err != nil {
		return "", ErrInvalidListQuery
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return "", ErrInvalidListQuery
	}
	if cursor.Version != 1 || cursor.OwnerScope != scope || cursor.OrgID != orgID || cursor.Status != status || cursor.After == "" {
		return "", ErrInvalidListQuery
	}
	after, err := uuid.Parse(cursor.After)
	if err != nil || after == uuid.Nil {
		return "", ErrInvalidListQuery
	}
	return cursor.After, nil
}

type organizationIDInput struct {
	Org string `path:"org"`
	ID  string `path:"id" format:"uuid"`
}
type platformIDInput struct {
	ID string `path:"id" format:"uuid"`
}
type proposalOwner struct {
	scope, orgID, actor string
}

func (h *Handler) organizationOwner(ctx context.Context, slug, action string) (proposalOwner, error) {
	org, identity, err := h.auth.AuthorizeOrganization(ctx, slug, action)
	if err != nil {
		return proposalOwner{}, err
	}
	return proposalOwner{scope: "organization", orgID: org.ID, actor: identity.Subject}, nil
}
func (h *Handler) platformOwner(ctx context.Context) (proposalOwner, error) {
	identity, err := h.auth.AuthorizePlatform(ctx)
	if err != nil {
		return proposalOwner{}, err
	}
	return proposalOwner{actor: identity.Subject}, nil
}
func (h *Handler) platformProposalOwner(ctx context.Context, id uuid.UUID) (proposalOwner, error) {
	owner, err := h.platformOwner(ctx)
	if err != nil {
		return proposalOwner{}, err
	}
	scope, orgID, err := h.store.ProposalOwner(ctx, id)
	if err != nil {
		return proposalOwner{}, riceHTTPError(err)
	}
	owner.scope, owner.orgID = scope, orgID
	return owner, nil
}

func parseProposalID(raw string) (uuid.UUID, error) {
	id, err := uuid.Parse(raw)
	if err != nil {
		return uuid.Nil, huma.Error400BadRequest("proposal id must be a UUID")
	}
	return id, nil
}

func (h *Handler) getOrganization(ctx context.Context, in *organizationIDInput) (*proposalOutput, error) {
	owner, err := h.organizationOwner(ctx, in.Org, "analytics.read")
	if err != nil {
		return nil, err
	}
	id, err := parseProposalID(in.ID)
	if err != nil {
		return nil, err
	}
	proposal, err := h.store.Get(ctx, owner.scope, owner.orgID, id)
	if err != nil {
		return nil, riceHTTPError(err)
	}
	return &proposalOutput{Status: http.StatusOK, Body: proposal}, nil
}
func (h *Handler) getPlatform(ctx context.Context, in *platformIDInput) (*proposalOutput, error) {
	id, err := parseProposalID(in.ID)
	if err != nil {
		return nil, err
	}
	owner, err := h.platformProposalOwner(ctx, id)
	if err != nil {
		return nil, err
	}
	proposal, err := h.store.Get(ctx, owner.scope, owner.orgID, id)
	if err != nil {
		return nil, riceHTTPError(err)
	}
	return &proposalOutput{Status: http.StatusOK, Body: proposal}, nil
}

type patchBody struct {
	Title            string `json:"title" minLength:"1" maxLength:"160"`
	Description      string `json:"description" maxLength:"4000"`
	ExpectedRevision int64  `json:"expectedRevision" minimum:"1"`
}
type organizationPatchInput struct {
	Org  string `path:"org"`
	ID   string `path:"id" format:"uuid"`
	Body patchBody
}
type platformPatchInput struct {
	ID   string `path:"id" format:"uuid"`
	Body patchBody
}

func (h *Handler) patchOrganization(ctx context.Context, in *organizationPatchInput) (*proposalOutput, error) {
	owner, err := h.organizationOwner(ctx, in.Org, "analytics.rice.draft")
	if err != nil {
		return nil, err
	}
	return h.patch(ctx, owner, in.ID, in.Body)
}
func (h *Handler) patchPlatform(ctx context.Context, in *platformPatchInput) (*proposalOutput, error) {
	id, err := parseProposalID(in.ID)
	if err != nil {
		return nil, err
	}
	owner, err := h.platformProposalOwner(ctx, id)
	if err != nil {
		return nil, err
	}
	return h.patch(ctx, owner, in.ID, in.Body)
}
func (h *Handler) patch(ctx context.Context, owner proposalOwner, rawID string, body patchBody) (*proposalOutput, error) {
	id, err := parseProposalID(rawID)
	if err != nil {
		return nil, err
	}
	if httpserver.InvalidText(body.Title) || httpserver.InvalidText(body.Description) {
		return nil, huma.Error400BadRequest("invalid proposal metadata")
	}
	if err := validateMetadata(body.Title, body.Description); err != nil {
		return nil, huma.Error400BadRequest("invalid proposal metadata")
	}
	proposal, err := h.store.UpdateDraft(ctx, owner.scope, owner.orgID, id, body.ExpectedRevision, body.Title, body.Description, owner.actor)
	if err != nil {
		return nil, riceHTTPError(err)
	}
	return &proposalOutput{Status: http.StatusOK, Body: proposal}, nil
}

type reachBody struct {
	Population       string `json:"population" enum:"active_users,active_organizations,active_clusters"`
	Window           string `json:"window" enum:"24h,7d,30d"`
	ExpectedRevision int64  `json:"expectedRevision" minimum:"1"`
}
type organizationReachInput struct {
	Org  string `path:"org"`
	ID   string `path:"id" format:"uuid"`
	Body reachBody
}
type platformReachInput struct {
	ID   string `path:"id" format:"uuid"`
	Body reachBody
}

func (h *Handler) reachOrganization(ctx context.Context, in *organizationReachInput) (*proposalOutput, error) {
	owner, err := h.organizationOwner(ctx, in.Org, "analytics.rice.draft")
	if err != nil {
		return nil, err
	}
	return h.reach(ctx, owner, in.ID, in.Body)
}
func (h *Handler) reachPlatform(ctx context.Context, in *platformReachInput) (*proposalOutput, error) {
	id, err := parseProposalID(in.ID)
	if err != nil {
		return nil, err
	}
	owner, err := h.platformProposalOwner(ctx, id)
	if err != nil {
		return nil, err
	}
	return h.reach(ctx, owner, in.ID, in.Body)
}
func (h *Handler) reach(ctx context.Context, owner proposalOwner, rawID string, body reachBody) (*proposalOutput, error) {
	id, err := parseProposalID(rawID)
	if err != nil {
		return nil, err
	}
	proposal, err := h.store.RefreshReach(ctx, owner.scope, owner.orgID, id, body.ExpectedRevision, body.Population, adoption.Window(body.Window), owner.actor)
	if err != nil {
		return nil, riceHTTPError(err)
	}
	return &proposalOutput{Status: http.StatusOK, Body: proposal}, nil
}

type scoresBody struct {
	Impact           float64 `json:"impact"`
	Confidence       int     `json:"confidence" minimum:"0" maximum:"100"`
	Effort           float64 `json:"effort"`
	ExpectedRevision int64   `json:"expectedRevision" minimum:"1"`
}
type organizationScoresInput struct {
	Org  string `path:"org"`
	ID   string `path:"id" format:"uuid"`
	Body scoresBody
}
type platformScoresInput struct {
	ID   string `path:"id" format:"uuid"`
	Body scoresBody
}

func (h *Handler) scoresOrganization(ctx context.Context, in *organizationScoresInput) (*proposalOutput, error) {
	owner, err := h.organizationOwner(ctx, in.Org, "analytics.rice.finalize")
	if err != nil {
		return nil, err
	}
	return h.scores(ctx, owner, in.ID, in.Body)
}
func (h *Handler) scoresPlatform(ctx context.Context, in *platformScoresInput) (*proposalOutput, error) {
	id, err := parseProposalID(in.ID)
	if err != nil {
		return nil, err
	}
	owner, err := h.platformProposalOwner(ctx, id)
	if err != nil {
		return nil, err
	}
	return h.scores(ctx, owner, in.ID, in.Body)
}
func (h *Handler) scores(ctx context.Context, owner proposalOwner, rawID string, body scoresBody) (*proposalOutput, error) {
	id, err := parseProposalID(rawID)
	if err != nil {
		return nil, err
	}
	if err := ValidateScores(body.Impact, body.Confidence, body.Effort); err != nil {
		return nil, huma.Error400BadRequest("invalid RICE scores")
	}
	proposal, err := h.store.UpdateScores(ctx, owner.scope, owner.orgID, id, body.ExpectedRevision, body.Impact, body.Confidence, body.Effort, owner.actor)
	if err != nil {
		return nil, riceHTTPError(err)
	}
	return &proposalOutput{Status: http.StatusOK, Body: proposal}, nil
}

type finalizeBody struct {
	ExpectedRevision int64 `json:"expectedRevision" minimum:"1"`
}
type organizationFinalizeInput struct {
	Org  string `path:"org"`
	ID   string `path:"id" format:"uuid"`
	Body finalizeBody
}
type platformFinalizeInput struct {
	ID   string `path:"id" format:"uuid"`
	Body finalizeBody
}

func (h *Handler) finalizeOrganization(ctx context.Context, in *organizationFinalizeInput) (*proposalOutput, error) {
	owner, err := h.organizationOwner(ctx, in.Org, "analytics.rice.finalize")
	if err != nil {
		return nil, err
	}
	return h.finalize(ctx, owner, in.ID, in.Body)
}
func (h *Handler) finalizePlatform(ctx context.Context, in *platformFinalizeInput) (*proposalOutput, error) {
	id, err := parseProposalID(in.ID)
	if err != nil {
		return nil, err
	}
	owner, err := h.platformProposalOwner(ctx, id)
	if err != nil {
		return nil, err
	}
	return h.finalize(ctx, owner, in.ID, in.Body)
}
func (h *Handler) finalize(ctx context.Context, owner proposalOwner, rawID string, body finalizeBody) (*proposalOutput, error) {
	id, err := parseProposalID(rawID)
	if err != nil {
		return nil, err
	}
	proposal, err := h.store.Finalize(ctx, owner.scope, owner.orgID, id, body.ExpectedRevision, owner.actor)
	if err != nil {
		return nil, riceHTTPError(err)
	}
	return &proposalOutput{Status: http.StatusOK, Body: proposal}, nil
}

type organizationRevisionsInput struct {
	Org   string `path:"org"`
	ID    string `path:"id" format:"uuid"`
	After int64  `query:"after" minimum:"0"`
	Limit int    `query:"limit" minimum:"1" maximum:"100" default:"50"`
}
type platformRevisionsInput struct {
	ID    string `path:"id" format:"uuid"`
	After int64  `query:"after" minimum:"0"`
	Limit int    `query:"limit" minimum:"1" maximum:"100" default:"50"`
}
type revisionListOutput struct {
	Body struct {
		Items      []Revision `json:"items"`
		NextCursor string     `json:"nextCursor,omitempty"`
	}
}

func (h *Handler) revisionsOrganization(ctx context.Context, in *organizationRevisionsInput) (*revisionListOutput, error) {
	owner, err := h.organizationOwner(ctx, in.Org, "analytics.read")
	if err != nil {
		return nil, err
	}
	return h.revisions(ctx, owner, in.ID, in.After, in.Limit)
}
func (h *Handler) revisionsPlatform(ctx context.Context, in *platformRevisionsInput) (*revisionListOutput, error) {
	id, err := parseProposalID(in.ID)
	if err != nil {
		return nil, err
	}
	owner, err := h.platformProposalOwner(ctx, id)
	if err != nil {
		return nil, err
	}
	return h.revisions(ctx, owner, in.ID, in.After, in.Limit)
}
func (h *Handler) revisions(ctx context.Context, owner proposalOwner, rawID string, after int64, limit int) (*revisionListOutput, error) {
	id, err := parseProposalID(rawID)
	if err != nil {
		return nil, err
	}
	items, next, err := h.store.RevisionsPage(ctx, owner.scope, owner.orgID, id, after, limit)
	if err != nil {
		return nil, riceHTTPError(err)
	}
	out := &revisionListOutput{}
	out.Body.Items = items
	out.Body.NextCursor = next
	return out, nil
}

func riceHTTPError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrNotFound):
		return huma.Error404NotFound("RICE proposal not found")
	case errors.Is(err, ErrRevisionConflict):
		return huma.Error409Conflict(err.Error())
	case errors.Is(err, ErrFinalized):
		return huma.Error409Conflict("finalized RICE proposals are immutable")
	case errors.Is(err, ErrIncomplete):
		return huma.Error422UnprocessableEntity("Reach and all manual scores are required")
	case errors.Is(err, ErrReachUnavailable):
		return huma.Error503ServiceUnavailable("Reach aggregate is unavailable")
	default:
		return err
	}
}
