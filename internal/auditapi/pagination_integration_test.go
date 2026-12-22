//go:build integration

package auditapi_test

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/types"
)

type auditPage struct {
	Events     []types.AuditEvent `json:"events"`
	NextCursor string             `json:"nextCursor"`
}

func insertAuditEvent(t *testing.T, database *db.DB, id, orgID, actor, action, objectType, objectID string, createdAt time.Time) {
	t.Helper()
	_, err := database.Pool.Exec(context.Background(), `INSERT INTO audit_events
		(id, org_id, actor, action, object_type, object_id, payload, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		id, orgID, actor, action, objectType, objectID, json.RawMessage(`{"message":"hello, \"world\""}`), createdAt)
	if err != nil {
		t.Fatal(err)
	}
}

func requestAuditPage(t *testing.T, serverURL, path string) (int, auditPage, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, serverURL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer reader")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var page auditPage
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(raw, &page); err != nil {
			t.Fatalf("decode audit page: %v; body = %s", err, raw)
		}
	}
	return resp.StatusCode, page, string(raw)
}

func auditEventIDs(events []types.AuditEvent) []string {
	ids := make([]string, len(events))
	for i, event := range events {
		ids[i] = event.ID
	}
	return ids
}

func requireAuditEventIDs(t *testing.T, page auditPage, want ...string) {
	t.Helper()
	got := auditEventIDs(page.Events)
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("event IDs = %v, want %v", got, want)
	}
}

func auditPagePath(base, cursor string) string {
	if cursor == "" {
		return base
	}
	separator := "?"
	if strings.Contains(base, "?") {
		separator = "&"
	}
	return base + separator + "cursor=" + url.QueryEscape(cursor)
}

func TestAuditCanonicalKeysetPagination(t *testing.T) {
	server, database := setupAuditServer(t)
	createdAt := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	for i := 1; i <= 6; i++ {
		insertAuditEvent(t, database, fmt.Sprintf("00000000-0000-0000-0000-00000000000%d", i), "org:1", "user-1", "cluster.created", "cluster", "cluster-1", createdAt)
	}
	insertAuditEvent(t, database, "00000000-0000-0000-0000-000000000007", "org:1", "user-1", "cluster.created", "cluster", "cluster-old", createdAt.Add(-time.Hour))

	base := "/api/v1/tenants/acme/audit-events?limit=2"
	status, first, raw := requestAuditPage(t, server.URL, base)
	if status != http.StatusOK {
		t.Fatalf("first page status = %d; body = %s", status, raw)
	}
	requireAuditEventIDs(t, first, "00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000002")
	if first.NextCursor == "" {
		t.Fatal("first page nextCursor is empty")
	}

	status, second, raw := requestAuditPage(t, server.URL, auditPagePath(base, first.NextCursor))
	if status != http.StatusOK {
		t.Fatalf("second page status = %d; body = %s", status, raw)
	}
	requireAuditEventIDs(t, second, "00000000-0000-0000-0000-000000000003", "00000000-0000-0000-0000-000000000004")
	if second.NextCursor == "" {
		t.Fatal("second page nextCursor is empty")
	}

	status, repeated, raw := requestAuditPage(t, server.URL, auditPagePath(base, first.NextCursor))
	if status != http.StatusOK {
		t.Fatalf("repeated second page status = %d; body = %s", status, raw)
	}
	requireAuditEventIDs(t, repeated, "00000000-0000-0000-0000-000000000003", "00000000-0000-0000-0000-000000000004")
	if repeated.NextCursor != second.NextCursor {
		t.Fatalf("repeated cursor = %q, want %q", repeated.NextCursor, second.NextCursor)
	}

	status, third, raw := requestAuditPage(t, server.URL, auditPagePath(base, second.NextCursor))
	if status != http.StatusOK {
		t.Fatalf("third page status = %d; body = %s", status, raw)
	}
	requireAuditEventIDs(t, third, "00000000-0000-0000-0000-000000000005", "00000000-0000-0000-0000-000000000006")
	if third.NextCursor == "" {
		t.Fatal("third page nextCursor is empty while an older event remains")
	}

	status, fourth, raw := requestAuditPage(t, server.URL, auditPagePath(base, third.NextCursor))
	if status != http.StatusOK {
		t.Fatalf("fourth page status = %d; body = %s", status, raw)
	}
	requireAuditEventIDs(t, fourth, "00000000-0000-0000-0000-000000000007")
	if fourth.NextCursor != "" {
		t.Fatalf("fourth page nextCursor = %q, want empty", fourth.NextCursor)
	}

	// The inclusive lower bound excludes the older event, so six rows are an
	// exact multiple of the page size and must not manufacture another cursor.
	bounded := base + "&from=" + url.QueryEscape(createdAt.Format(time.RFC3339))
	cursor := ""
	for pageNumber := 1; pageNumber <= 3; pageNumber++ {
		status, page, raw := requestAuditPage(t, server.URL, auditPagePath(bounded, cursor))
		if status != http.StatusOK {
			t.Fatalf("bounded page %d status = %d; body = %s", pageNumber, status, raw)
		}
		requireAuditEventIDs(t, page,
			fmt.Sprintf("00000000-0000-0000-0000-00000000000%d", pageNumber*2-1),
			fmt.Sprintf("00000000-0000-0000-0000-00000000000%d", pageNumber*2))
		cursor = page.NextCursor
	}
	if cursor != "" {
		t.Fatalf("exact-multiple bounded page nextCursor = %q, want empty", cursor)
	}

	status, empty, raw := requestAuditPage(t, server.URL, "/api/v1/tenants/acme/audit-events?actor=nobody")
	if status != http.StatusOK {
		t.Fatalf("empty page status = %d; body = %s", status, raw)
	}
	if len(empty.Events) != 0 || empty.NextCursor != "" {
		t.Fatalf("empty page = %+v, want no events or cursor", empty)
	}
}

func TestAuditCanonicalKeysetConcurrentInserts(t *testing.T) {
	server, database := setupAuditServer(t)
	createdAt := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	for i := 1; i <= 4; i++ {
		insertAuditEvent(t, database, fmt.Sprintf("00000000-0000-0000-0000-00000000000%d", i), "org:1", "user-1", "cluster.created", "cluster", "cluster-1", createdAt)
	}
	base := "/api/v1/tenants/acme/audit-events?limit=2"
	_, first, _ := requestAuditPage(t, server.URL, base)
	requireAuditEventIDs(t, first, "00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000002")
	if first.NextCursor == "" {
		t.Fatal("first page nextCursor is empty")
	}

	// Newer rows and rows before the cursor belong to an earlier page and must
	// not shift the continuation. A same-time row after the cursor appears once.
	insertAuditEvent(t, database, "00000000-0000-0000-0000-000000000010", "org:1", "user-1", "cluster.created", "cluster", "cluster-newer", createdAt.Add(time.Hour))
	insertAuditEvent(t, database, "00000000-0000-0000-0000-000000000000", "org:1", "user-1", "cluster.created", "cluster", "cluster-before-cursor", createdAt)
	insertAuditEvent(t, database, "00000000-0000-0000-0000-000000000005", "org:1", "user-1", "cluster.created", "cluster", "cluster-after-cursor", createdAt)

	_, second, _ := requestAuditPage(t, server.URL, auditPagePath(base, first.NextCursor))
	requireAuditEventIDs(t, second, "00000000-0000-0000-0000-000000000003", "00000000-0000-0000-0000-000000000004")
	if second.NextCursor == "" {
		t.Fatal("second page nextCursor is empty")
	}
	_, third, _ := requestAuditPage(t, server.URL, auditPagePath(base, second.NextCursor))
	requireAuditEventIDs(t, third, "00000000-0000-0000-0000-000000000005")
	if third.NextCursor != "" {
		t.Fatalf("third page nextCursor = %q, want empty", third.NextCursor)
	}
}

func TestAuditCanonicalFiltersExportAndCursorBinding(t *testing.T) {
	server, database := setupAuditServer(t)
	createdAt := time.Date(2026, 6, 1, 0, 0, 0, 123456000, time.UTC)
	insertAuditEvent(t, database, "00000000-0000-0000-0000-000000000001", "org:1", "user-1", "cluster.created", "cluster", "cluster-1", createdAt)
	insertAuditEvent(t, database, "00000000-0000-0000-0000-000000000002", "org:1", "user-2", "cluster.created", "cluster", "cluster-2", createdAt)
	insertAuditEvent(t, database, "00000000-0000-0000-0000-000000000003", "org:1", "user-1", "instance.updated", "instance", "instance-1", createdAt)
	insertAuditEvent(t, database, "00000000-0000-0000-0000-000000000004", "org:1", "user-1", "cluster.created", "cluster", "cluster-old", createdAt.Add(-time.Hour))
	insertAuditEvent(t, database, "00000000-0000-0000-0000-000000000005", "org:2", "user-1", "cluster.created", "cluster", "cluster-other-org", createdAt)

	filters := "actor=user-1&action=cluster.created&objectType=cluster&from=" + url.QueryEscape(createdAt.Format(time.RFC3339Nano)) + "&to=" + url.QueryEscape(createdAt.Format(time.RFC3339Nano))
	status, page, raw := requestAuditPage(t, server.URL, "/api/v1/tenants/acme/audit-events?"+filters)
	if status != http.StatusOK {
		t.Fatalf("filtered list status = %d; body = %s", status, raw)
	}
	requireAuditEventIDs(t, page, "00000000-0000-0000-0000-000000000001")

	status, rawBytes := auditRequest(t, server, http.MethodGet, "/api/v1/tenants/acme/audit-events/export?"+filters, "reader", "")
	if status != http.StatusOK {
		t.Fatalf("filtered export status = %d; body = %s", status, rawBytes)
	}
	csvBody := string(rawBytes)
	if !strings.HasPrefix(csvBody, "id,tenant,actor,action,objectType,objectName,detail,at\n") {
		t.Fatalf("CSV header mismatch: %s", csvBody)
	}
	rows, err := csv.NewReader(strings.NewReader(csvBody)).ReadAll()
	if err != nil {
		t.Fatalf("parse CSV: %v; body = %s", err, csvBody)
	}
	if len(rows) != 2 {
		t.Fatalf("CSV row count = %d, want header plus one event: %s", len(rows), csvBody)
	}
	wantRow := []string{"00000000-0000-0000-0000-000000000001", "acme", "user-1", "cluster.created", "cluster", "cluster-1", `{"message": "hello, \"world\""}`, "2026-06-01T00:00:00Z"}
	for i, want := range wantRow {
		if rows[1][i] != want {
			t.Errorf("CSV field %d = %q, want %q", i, rows[1][i], want)
		}
	}

	_, first, _ := requestAuditPage(t, server.URL, "/api/v1/tenants/acme/audit-events?limit=1")
	if first.NextCursor == "" {
		t.Fatal("first unfiltered page nextCursor is empty")
	}
	status, _, raw = requestAuditPage(t, server.URL, auditPagePath("/api/v1/tenants/acme/audit-events?limit=1&actor=user-1", first.NextCursor))
	if status != http.StatusBadRequest {
		t.Fatalf("changed-filter cursor status = %d, want 400; body = %s", status, raw)
	}
	if !strings.Contains(raw, "cursor") {
		t.Fatalf("changed-filter cursor error = %s, want cursor detail", raw)
	}

	for _, cursor := range []string{"not-base64", "e30", "W10", "eyJ2IjoiMSJ9"} {
		status, _, raw = requestAuditPage(t, server.URL, "/api/v1/tenants/acme/audit-events?cursor="+url.QueryEscape(cursor))
		if status != http.StatusBadRequest {
			t.Errorf("malformed cursor %q status = %d, want 400; body = %s", cursor, status, raw)
		}
		for _, marker := range []string{"sqlstate", "22007", "invalid input syntax", "pgx", "postgres"} {
			if strings.Contains(strings.ToLower(raw), marker) {
				t.Errorf("malformed cursor response leaks %q: %s", marker, raw)
			}
		}
	}

}
