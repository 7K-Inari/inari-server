//go:build integration

package auditapi_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestAuditTimestampFiltersReturn400(t *testing.T) {
	server, _ := setupAuditServer(t)

	for _, tc := range []struct {
		name       string
		path       string
		wantDetail string
	}{
		{name: "list from", path: "/api/v1/tenants/acme/audit-events?from=not-a-time", wantDetail: "from must be a valid RFC3339 timestamp"},
		{name: "list to", path: "/api/v1/tenants/acme/audit-events?to=not-a-time", wantDetail: "to must be a valid RFC3339 timestamp"},
		{name: "csv from", path: "/api/v1/tenants/acme/audit-events/export?from=not-a-time", wantDetail: "from must be a valid RFC3339 timestamp"},
		{name: "csv to", path: "/api/v1/tenants/acme/audit-events/export?to=not-a-time", wantDetail: "to must be a valid RFC3339 timestamp"},
		{name: "zone hour", path: "/api/v1/tenants/acme/audit-events?from=" + url.QueryEscape("2026-01-01T00:00:00+24:00"), wantDetail: "from must be a valid RFC3339 timestamp"},
		{name: "zone minute", path: "/api/v1/tenants/acme/audit-events?to=" + url.QueryEscape("2026-01-01T00:00:00+00:60"), wantDetail: "to must be a valid RFC3339 timestamp"},
		{name: "comma fraction", path: "/api/v1/tenants/acme/audit-events/export?from=" + url.QueryEscape("2026-01-01T00:00:00,123Z"), wantDetail: "from must be a valid RFC3339 timestamp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, raw := auditRequest(t, server, http.MethodGet, tc.path, "reader", "")
			body := string(raw)
			if status != http.StatusBadRequest {
				t.Errorf("invalid timestamp status = %d, want 400; body = %s", status, body)
			}
			if !strings.Contains(body, tc.wantDetail) {
				t.Errorf("invalid timestamp detail = %s, want %q", body, tc.wantDetail)
			}
			for _, marker := range []string{"sqlstate", "22007", "invalid input syntax", "pgx", "postgres", "parsing time"} {
				if strings.Contains(strings.ToLower(body), marker) {
					t.Errorf("invalid timestamp response leaks %q: %s", marker, body)
				}
			}
		})
	}

	for _, base := range []string{"/api/v1/tenants/acme/audit-events", "/api/v1/tenants/acme/audit-events/export"} {
		status, raw := auditRequest(t, server, http.MethodGet, base, "reader", "")
		if status != http.StatusOK {
			t.Errorf("empty timestamp filters %s status = %d, want 200; body = %s", base, status, raw)
		}

		for _, from := range []string{
			"2026-01-01T00:00:00.123456789+02:00",
			"2026-01-01T00:00:00+16:00",
			"2026-01-01T00:00:00+23:59",
			"0000-01-01T00:00:00Z",
			"0000-01-01T00:00:00+23:59",
			"9999-12-31T23:59:59-23:59",
		} {
			query := "?from=" + url.QueryEscape(from) +
				"&to=" + url.QueryEscape("2026-12-01T00:00:00Z")
			status, raw = auditRequest(t, server, http.MethodGet, base+query, "reader", "")
			if status != http.StatusOK {
				t.Errorf("valid RFC3339 filters %s from %q status = %d, want 200; body = %s", base, from, status, raw)
			}
			if strings.HasSuffix(base, "/export") && !strings.HasPrefix(string(raw), "id,tenant,actor,action") {
				t.Errorf("valid CSV export body = %s", raw)
			}
		}
	}

	status, raw := auditRequest(t, server, http.MethodGet, "/api/v1/tenants/acme/audit-events?limit=not-an-integer", "reader", "")
	if status != http.StatusUnprocessableEntity {
		t.Errorf("structural query validation status = %d, want 422; body = %s", status, raw)
	}
}

func TestLegacyAuditRoutesNotFound(t *testing.T) {
	server, _ := setupAuditServer(t)
	for _, path := range []string{"/api/v1/tenants/acme/audit", "/api/v1/tenants/acme/audit/export"} {
		status, raw := auditRequest(t, server, http.MethodGet, path, "reader", "")
		if status != http.StatusNotFound {
			t.Errorf("legacy route %s status = %d, want 404; body = %s", path, status, raw)
		}
	}
}
