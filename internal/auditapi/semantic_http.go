package auditapi

import (
	"context"
	"encoding/csv"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/types"
)

func (h *SemanticHandler) RegisterRoutes(api huma.API) {
	huma.Register(api, huma.Operation{OperationID: "ingestAuditEvent", Method: http.MethodPost, Path: "/api/v1/tenants/{org}/audit-events", Summary: "Append a generic audit event for an authorized machine service", Security: httpserver.SecurityRequirement()}, h.legacy.ingest)
	huma.Register(api, huma.Operation{OperationID: "listAuditEvents", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/audit-events", Summary: "List org audit events, newest first (filterable by actor, action, objectType, and time)", Security: httpserver.SecurityRequirement(), Errors: []int{400, 401, 403, 404}}, h.list)
	huma.Register(api, huma.Operation{OperationID: "exportAuditEvents", Method: http.MethodGet, Path: "/api/v1/tenants/{org}/audit-events/export", Summary: "Org audit events as CSV (same filters as the canonical list)", Security: httpserver.SecurityRequirement(), Errors: []int{400, 401, 403, 404}}, h.exportCSV)
}

func (h *SemanticHandler) list(ctx context.Context, in *listEventsInput) (*listEventsOutput, error) {
	if err := normalizeAuditTimestamps(&in.From, &in.To); err != nil {
		return nil, err
	}
	org, _, err := h.authorizeOrg(ctx, in.Org, "audit.events.read")
	if err != nil {
		return nil, err
	}
	cursor, err := decodeAuditCursor(in.Cursor, in, org.ID)
	if err != nil {
		return nil, err
	}
	filter := audit.EventFilter{Action: in.Action, Actor: in.Actor, ObjectType: in.ObjectType, From: in.From, To: in.To, Limit: in.Limit}
	if !cursor.CreatedAt.IsZero() {
		filter.CursorCreatedAt = cursor.CreatedAt.Format(time.RFC3339Nano)
		filter.CursorID = cursor.ID
	}
	page, err := h.legacy.store.ListFilteredPage(ctx, h.legacy.db.Pool, org.ID, filter)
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

func (h *SemanticHandler) exportCSV(ctx context.Context, in *exportEventsInput) (*struct {
	ContentType string `header:"Content-Type"`
	Body        []byte
}, error) {
	if err := normalizeAuditTimestamps(&in.From, &in.To); err != nil {
		return nil, err
	}
	org, _, err := h.authorizeOrg(ctx, in.Org, "audit.events.export")
	if err != nil {
		return nil, err
	}
	events, err := h.legacy.store.ListFiltered(ctx, h.legacy.db.Pool, org.ID, audit.EventFilter{
		Action: in.Action, Actor: in.Actor, ObjectType: in.ObjectType, From: in.From, To: in.To, Limit: in.Limit,
	})
	if err != nil {
		return nil, err
	}
	var builder strings.Builder
	builder.WriteString("id,tenant,actor,action,objectType,objectName,detail,at\n")
	writer := csv.NewWriter(&builder)
	for _, event := range toUIEvents(org.Slug, events) {
		_ = writer.Write([]string{event.ID, event.Tenant, event.Actor, event.Action, event.ObjectType, event.ObjectName, event.Detail, event.At})
	}
	writer.Flush()
	return &struct {
		ContentType string `header:"Content-Type"`
		Body        []byte
	}{ContentType: "text/csv; charset=utf-8", Body: []byte(builder.String())}, nil
}
