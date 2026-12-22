// Package auditapi exposes the org-scoped, filterable audit log REST surface
// (v1 feature "Audit log — every action, filterable, exportable", plan §7.1).
// It lives outside internal/audit because tenancy imports audit for the
// outbox, and the handler needs tenancy's sentinel errors.
package auditapi

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/types"
)

// TenantResolver resolves a tenant slug to its record (tenancy.Service).
type TenantResolver interface {
	GetTenant(ctx context.Context, slug string) (*types.Organization, error)
}

// Handler exposes the audit REST surface.
type Handler struct {
	db                     *db.DB
	store                  *audit.Store
	tenants                TenantResolver
	authz                  authz.Authorizer
	auditServiceIdentities map[string]string
}

func NewHandler(d *db.DB, store *audit.Store, tenants TenantResolver, az authz.Authorizer) *Handler {
	return &Handler{db: d, store: store, tenants: tenants, authz: az}
}

// WithAuditServiceIdentities configures exact OAuth client/subject pairs that
// may append and read audit events without an interactive tenant membership.
func (h *Handler) WithAuditServiceIdentities(identities map[string]string) *Handler {
	h.auditServiceIdentities = identities
	return h
}

// RegisterRoutes mounts the audit API on the huma API instance.
func (h *Handler) RegisterRoutes(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID: "ingestAuditEvent",
		Method:      http.MethodPost,
		Path:        "/api/v1/tenants/{org}/audit-events",
		Summary:     "Append a generic audit event for an authorized machine service",
		Security:    httpserver.SecurityRequirement(),
	}, h.ingest)

	huma.Register(api, huma.Operation{
		OperationID: "listAuditEvents",
		Method:      http.MethodGet,
		Path:        "/api/v1/tenants/{org}/audit-events",
		Summary:     "List org audit events, newest first (filterable by actor, action, objectType, and time)",
		Security:    httpserver.SecurityRequirement(),
		Errors:      []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound},
	}, h.list)

	huma.Register(api, huma.Operation{
		OperationID: "exportAuditEvents",
		Method:      http.MethodGet,
		Path:        "/api/v1/tenants/{org}/audit-events/export",
		Summary:     "Org audit events as CSV (same filters as the canonical list)",
		Security:    httpserver.SecurityRequirement(),
		Errors:      []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound},
	}, h.exportCSV)

	huma.Register(api, huma.Operation{
		OperationID: "listAuditLog",
		Method:      http.MethodGet,
		Path:        "/api/v1/tenants/{org}/audit",
		Summary:     "Org audit log in the console's shape (filterable by actor/action/objectType/from/to)",
		Security:    httpserver.SecurityRequirement(),
		Errors:      []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound},
	}, h.listUI)

	huma.Register(api, huma.Operation{
		OperationID: "exportAuditLog",
		Method:      http.MethodGet,
		Path:        "/api/v1/tenants/{org}/audit/export",
		Summary:     "Org audit log as CSV (same filters as the list)",
		Security:    httpserver.SecurityRequirement(),
		Errors:      []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound},
	}, h.exportCSV)
}

const auditServiceScope = "audit"

type ingestEventInput struct {
	Org  string `path:"org"`
	Body struct {
		EventID    string         `json:"eventId" minLength:"1" maxLength:"128"`
		Actor      string         `json:"actor" minLength:"1" maxLength:"256"`
		Action     string         `json:"action" minLength:"1" maxLength:"128"`
		ObjectType string         `json:"objectType" minLength:"1" maxLength:"128"`
		ObjectID   string         `json:"objectId" minLength:"1" maxLength:"256"`
		Payload    map[string]any `json:"payload"`
	}
}

type ingestEventOutput struct {
	Body struct {
		Event  types.AuditEvent `json:"event"`
		Replay bool             `json:"replay"`
	}
}

func (h *Handler) authorizeAuditService(ctx context.Context) (*authn.Identity, error) {
	id := httpserver.IdentityFromContext(ctx)
	if id == nil {
		return nil, huma.Error401Unauthorized("unauthenticated")
	}
	expected, configured := h.auditServiceIdentities[id.AuthorizedParty]
	if !configured || expected == "" || id.Subject != expected || !id.HasScope(auditServiceScope) {
		return nil, huma.Error403Forbidden("audit service identity is not authorized")
	}
	return id, nil
}

func (h *Handler) ingest(ctx context.Context, in *ingestEventInput) (*ingestEventOutput, error) {
	identity, err := h.authorizeAuditService(ctx)
	if err != nil {
		return nil, err
	}
	org, err := h.tenants.GetTenant(ctx, in.Org)
	if errors.Is(err, tenancy.ErrOrgNotFound) {
		return nil, huma.Error404NotFound("organization not found")
	}
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(in.Body.Payload)
	if err != nil {
		return nil, huma.Error400BadRequest("payload must be valid JSON")
	}
	event, replay, err := h.store.RecordExternal(ctx, h.db, audit.ExternalEvent{
		ClientID: identity.AuthorizedParty, EventID: in.Body.EventID, OrgID: org.ID,
		Actor: in.Body.Actor, Impersonator: identity.AuthorizedParty + ":" + identity.Subject,
		Action: in.Body.Action, ObjectType: in.Body.ObjectType, ObjectID: in.Body.ObjectID, Payload: payload,
	})
	if errors.Is(err, audit.ErrInvalidExternalEvent) {
		return nil, huma.Error400BadRequest("invalid external audit event")
	}
	if errors.Is(err, audit.ErrExternalEventConflict) {
		return nil, huma.Error409Conflict("event ID was already used for different content")
	}
	if err != nil {
		return nil, err
	}
	out := &ingestEventOutput{}
	out.Body.Event = event
	out.Body.Replay = replay
	return out, nil
}

func (h *Handler) authorizeOrg(ctx context.Context, slug, relation string) (*types.Organization, *authn.Identity, error) {
	id := httpserver.IdentityFromContext(ctx)
	if id == nil {
		return nil, nil, huma.Error401Unauthorized("unauthenticated")
	}
	machineService := false
	if _, configured := h.auditServiceIdentities[id.AuthorizedParty]; configured {
		if _, err := h.authorizeAuditService(ctx); err != nil {
			return nil, nil, err
		}
		machineService = true
	}
	if !machineService && !id.MemberOf(slug) {
		return nil, nil, huma.Error403Forbidden("not a member of this organization")
	}
	org, err := h.tenants.GetTenant(ctx, slug)
	if errors.Is(err, tenancy.ErrOrgNotFound) {
		return nil, nil, huma.Error404NotFound("organization not found")
	}
	if err != nil {
		return nil, nil, err
	}
	if !machineService {
		ok, err := h.authz.Check(ctx, authz.UserObject(id.Subject), relation, authz.OrgObject(org.ID))
		if err != nil {
			return nil, nil, err
		}
		if !ok {
			return nil, nil, huma.Error403Forbidden("insufficient permissions")
		}
	}
	return org, id, nil
}

type listEventsInput struct {
	Org        string `path:"org"`
	Action     string `query:"action" doc:"Exact action filter, e.g. cluster.created"`
	Actor      string `query:"actor" doc:"Exact actor (subject) filter"`
	ObjectType string `query:"objectType" doc:"Exact object type filter"`
	From       string `query:"from" doc:"Inclusive RFC3339 created-at lower bound"`
	To         string `query:"to" doc:"Inclusive RFC3339 created-at upper bound"`
	Limit      int    `query:"limit" doc:"Max events to return (default 100, max 500)"`
	Cursor     string `query:"cursor" maxLength:"2048" doc:"Opaque keyset continuation from nextCursor"`
}

type exportEventsInput struct {
	Org        string `path:"org"`
	Action     string `query:"action" doc:"Exact action filter, e.g. cluster.created"`
	Actor      string `query:"actor" doc:"Exact actor (subject) filter"`
	ObjectType string `query:"objectType" doc:"Exact object type filter"`
	From       string `query:"from" doc:"Inclusive RFC3339 created-at lower bound"`
	To         string `query:"to" doc:"Inclusive RFC3339 created-at upper bound"`
	Limit      int    `query:"limit" doc:"Max events to return (default 100, max 500)"`
}

type listEventsOutput struct {
	Body struct {
		Events     []types.AuditEvent `json:"events"`
		NextCursor string             `json:"nextCursor,omitempty"`
	}
}

const auditCursorVersion = 1

type auditCursorPayload struct {
	Version   int       `json:"v"`
	OrgID     string    `json:"orgId"`
	Filter    string    `json:"filter"`
	CreatedAt time.Time `json:"createdAt"`
	ID        string    `json:"id"`
}

func auditFilterFingerprint(in *listEventsInput) string {
	raw, _ := json.Marshal([5]string{in.Action, in.Actor, in.ObjectType, in.From, in.To})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func encodeAuditCursor(in *listEventsInput, orgID string, cursor audit.EventCursor) string {
	raw, _ := json.Marshal(auditCursorPayload{
		Version: auditCursorVersion, OrgID: orgID, Filter: auditFilterFingerprint(in),
		CreatedAt: cursor.CreatedAt.UTC(), ID: cursor.ID,
	})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func invalidAuditCursor() error {
	return huma.Error400BadRequest("cursor is invalid or does not match the audit query")
}

func decodeAuditCursor(raw string, in *listEventsInput, orgID string) (audit.EventCursor, error) {
	if raw == "" {
		return audit.EventCursor{}, nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return audit.EventCursor{}, invalidAuditCursor()
	}
	var payload auditCursorPayload
	decoder := json.NewDecoder(strings.NewReader(string(decoded)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil {
		return audit.EventCursor{}, invalidAuditCursor()
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return audit.EventCursor{}, invalidAuditCursor()
	}
	if payload.Version != auditCursorVersion || payload.OrgID != orgID ||
		payload.Filter != auditFilterFingerprint(in) || payload.CreatedAt.IsZero() {
		return audit.EventCursor{}, invalidAuditCursor()
	}
	if _, err := uuid.Parse(payload.ID); err != nil {
		return audit.EventCursor{}, invalidAuditCursor()
	}
	return audit.EventCursor{CreatedAt: payload.CreatedAt.UTC(), ID: payload.ID}, nil
}

func (h *Handler) list(ctx context.Context, in *listEventsInput) (*listEventsOutput, error) {
	if err := normalizeAuditTimestamps(&in.From, &in.To); err != nil {
		return nil, err
	}
	org, _, err := h.authorizeOrg(ctx, in.Org, authz.RelationTenantRead)
	if err != nil {
		return nil, err
	}
	cursor, err := decodeAuditCursor(in.Cursor, in, org.ID)
	if err != nil {
		return nil, err
	}
	filter := audit.EventFilter{
		Action: in.Action, Actor: in.Actor, ObjectType: in.ObjectType, From: in.From, To: in.To, Limit: in.Limit,
	}
	if !cursor.CreatedAt.IsZero() {
		filter.CursorCreatedAt = cursor.CreatedAt.Format(time.RFC3339Nano)
		filter.CursorID = cursor.ID
	}
	page, err := h.store.ListFilteredPage(ctx, h.db.Pool, org.ID, filter)
	if err != nil {
		return nil, err
	}
	out := &listEventsOutput{}
	out.Body.Events = page.Events
	if out.Body.Events == nil {
		out.Body.Events = []types.AuditEvent{}
	}
	if page.Next != nil {
		out.Body.NextCursor = encodeAuditCursor(in, org.ID, *page.Next)
	}
	return out, nil
}

// --- Console-compat surface (inari-ui src/api/audit.ts contract) ----------

// uiAuditEvent mirrors the console's AuditEvent shape exactly.
type uiAuditEvent struct {
	ID         string `json:"id"`
	Tenant     string `json:"tenant"`
	Actor      string `json:"actor"`
	Action     string `json:"action"`
	ObjectType string `json:"objectType"`
	ObjectName string `json:"objectName"`
	Detail     string `json:"detail"`
	At         string `json:"at"`
}

type listAuditUIInput struct {
	Org        string `path:"org"`
	Actor      string `query:"actor"`
	Action     string `query:"action"`
	ObjectType string `query:"objectType"`
	From       string `query:"from"`
	To         string `query:"to"`
	Limit      int    `query:"limit"`
}

// time.Parse accepts comma fractions and normalizes out-of-range zone
// components, so check the RFC3339 lexical form in addition to parsing.
var rfc3339Syntax = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)

// normalizeAuditTimestamps validates the bounds and converts them to UTC so
// PostgreSQL accepts every RFC3339 offset. PostgreSQL has no year zero, so
// non-positive astronomical years use the equivalent BC notation.
func normalizeAuditTimestamps(from, to *string) error {
	for _, filter := range []struct {
		name  string
		value *string
	}{
		{name: "from", value: from},
		{name: "to", value: to},
	} {
		if *filter.value == "" {
			continue
		}
		if !rfc3339Syntax.MatchString(*filter.value) {
			return huma.Error400BadRequest(filter.name + " must be a valid RFC3339 timestamp")
		}
		parsed, err := time.Parse(time.RFC3339, *filter.value)
		if err != nil {
			return huma.Error400BadRequest(filter.name + " must be a valid RFC3339 timestamp")
		}
		utc := parsed.UTC()
		if utc.Year() <= 0 {
			*filter.value = fmt.Sprintf("%04d-%02d-%02dT%s BC",
				1-utc.Year(), int(utc.Month()), utc.Day(), utc.Format("15:04:05.999999999Z07:00"))
			continue
		}
		*filter.value = utc.Format(time.RFC3339Nano)
	}
	return nil
}

type listAuditUIOutput struct {
	Body struct {
		Events []uiAuditEvent `json:"events"`
	}
}

func toUIEvents(slug string, events []types.AuditEvent) []uiAuditEvent {
	out := make([]uiAuditEvent, 0, len(events))
	for _, ev := range events {
		out = append(out, uiAuditEvent{
			ID:         ev.ID,
			Tenant:     slug,
			Actor:      ev.Actor,
			Action:     ev.Action,
			ObjectType: ev.ObjectType,
			ObjectName: ev.ObjectID,
			Detail:     string(ev.Payload),
			At:         ev.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
		})
	}
	return out
}

func (h *Handler) listUI(ctx context.Context, in *listAuditUIInput) (*listAuditUIOutput, error) {
	if err := normalizeAuditTimestamps(&in.From, &in.To); err != nil {
		return nil, err
	}
	org, _, err := h.authorizeOrg(ctx, in.Org, authz.RelationTenantRead)
	if err != nil {
		return nil, err
	}
	events, err := h.store.ListFiltered(ctx, h.db.Pool, org.ID, audit.EventFilter{
		Action: in.Action, Actor: in.Actor, ObjectType: in.ObjectType, From: in.From, To: in.To, Limit: in.Limit,
	})
	if err != nil {
		return nil, err
	}
	out := &listAuditUIOutput{}
	out.Body.Events = toUIEvents(org.Slug, events)
	return out, nil
}

// exportCSV returns the same events as a text/csv download (raw body).
func (h *Handler) exportCSV(ctx context.Context, in *exportEventsInput) (*struct {
	ContentType string `header:"Content-Type"`
	Body        []byte
}, error) {
	if err := normalizeAuditTimestamps(&in.From, &in.To); err != nil {
		return nil, err
	}
	org, _, err := h.authorizeOrg(ctx, in.Org, authz.RelationTenantRead)
	if err != nil {
		return nil, err
	}
	events, err := h.store.ListFiltered(ctx, h.db.Pool, org.ID, audit.EventFilter{
		Action: in.Action, Actor: in.Actor, ObjectType: in.ObjectType, From: in.From, To: in.To, Limit: in.Limit,
	})
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	b.WriteString("id,tenant,actor,action,objectType,objectName,detail,at\n")
	cw := csv.NewWriter(&b)
	for _, ev := range toUIEvents(org.Slug, events) {
		_ = cw.Write([]string{ev.ID, ev.Tenant, ev.Actor, ev.Action, ev.ObjectType, ev.ObjectName, ev.Detail, ev.At})
	}
	cw.Flush()
	return &struct {
		ContentType string `header:"Content-Type"`
		Body        []byte
	}{ContentType: "text/csv; charset=utf-8", Body: []byte(b.String())}, nil
}
