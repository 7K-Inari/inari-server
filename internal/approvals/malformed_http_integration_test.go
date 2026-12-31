//go:build integration

package approvals

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestApprovalMalformedUUIDReturns400(t *testing.T) {
	srv, database := itDecideServer(t, allowAll(), decideGrants{}, nil)
	defer srv.Close()

	count := func(query string) int {
		t.Helper()
		var n int
		if err := database.Pool.QueryRow(context.Background(), query).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	beforeApprovals := count(`SELECT count(*) FROM approval_requests`)
	beforeAudit := count(`SELECT count(*) FROM audit_events`)
	beforeOutbox := count(`SELECT count(*) FROM outbox`)

	tests := []struct {
		name string
		call func(id string) (int, string)
	}{
		{
			name: "get",
			call: func(id string) (int, string) {
				return itReq(t, srv, "/api/v1/tenants/acme/approvals/"+id, "good")
			},
		},
		{
			name: "decide",
			call: func(id string) (int, string) {
				return itDecide(t, srv, "acme", id, "acme-only")
			},
		},
		{
			name: "cancel",
			call: func(id string) (int, string) {
				return itCancel(t, srv, "acme", id, "good")
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			status, body := tc.call("0")
			if status != http.StatusBadRequest {
				t.Errorf("malformed approval id status = %d, want 400; body = %s", status, body)
			}
			if !strings.Contains(body, "approval id must be a valid UUID") {
				t.Errorf("malformed approval id detail = %s", body)
			}
			for _, marker := range []string{"sqlstate", "22p02", "invalid input syntax", "pgx", "postgres", "constraint"} {
				if strings.Contains(strings.ToLower(body), marker) {
					t.Errorf("malformed approval id response leaks %q: %s", marker, body)
				}
			}

			const canonicalID = "00000000-0000-0000-0000-000000000000"
			for _, id := range []string{
				canonicalID,
				"urn:uuid:" + canonicalID,
				"{" + canonicalID + "}",
				strings.ReplaceAll(canonicalID, "-", ""),
			} {
				status, body = tc.call(id)
				if status != http.StatusNotFound {
					t.Errorf("well-formed unknown approval id %q status = %d, want 404; body = %s", id, status, body)
				}
				if !strings.Contains(body, "approval request not found") {
					t.Errorf("well-formed unknown approval id %q detail = %s", id, body)
				}
			}
		})
	}

	if got := count(`SELECT count(*) FROM approval_requests`); got != beforeApprovals {
		t.Errorf("approval rows changed from %d to %d", beforeApprovals, got)
	}
	if got := count(`SELECT count(*) FROM audit_events`); got != beforeAudit {
		t.Errorf("audit rows changed from %d to %d", beforeAudit, got)
	}
	if got := count(`SELECT count(*) FROM outbox`); got != beforeOutbox {
		t.Errorf("outbox rows changed from %d to %d", beforeOutbox, got)
	}
}
