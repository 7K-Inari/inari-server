//go:build integration

package approvals

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/types"
)

func itPut(t *testing.T, srv *httptest.Server, path, token string, body any) (int, string) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return itPutRaw(t, srv, path, token, string(raw))
}

func itPutRaw(t *testing.T, srv *httptest.Server, path, token, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var sb strings.Builder
	_, _ = io.Copy(&sb, resp.Body)
	return resp.StatusCode, sb.String()
}

func decodeConfig(t *testing.T, body string) types.ApprovalConfigRecord {
	t.Helper()
	var out types.ApprovalConfigRecord
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	return out
}

// TestGetApprovalConfigDefaults covers GET with no stored row: effective
// defaults with null updatedAt, plus the auth matrix.
func TestGetApprovalConfigDefaults(t *testing.T) {
	srv, database := itServer(t, allowAll())
	defer srv.Close()

	code, body := itReq(t, srv, "/api/v1/tenants/acme/approval-config", "good")
	if code != http.StatusOK {
		t.Fatalf("GET: %d %s", code, body)
	}
	rec := decodeConfig(t, body)
	if rec.OrgID != "org:1" {
		t.Errorf("orgId = %q, want org:1", rec.OrgID)
	}
	if rec.UpdatedAt != nil {
		t.Errorf("updatedAt = %v, want null for defaults", rec.UpdatedAt)
	}
	if rec.Config.DefaultPolicy != types.ApprovalPolicyAuto {
		t.Errorf("defaultPolicy = %q, want auto", rec.Config.DefaultPolicy)
	}
	if rec.Config.ApprovalTTL != DefaultTTL.String() {
		t.Errorf("approvalTtl = %q, want %q", rec.Config.ApprovalTTL, DefaultTTL.String())
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &envelope); err != nil {
		t.Fatal(err)
	}
	if raw, ok := envelope["updatedAt"]; !ok || string(raw) != "null" {
		t.Errorf("default updatedAt = %s (present=%t), want explicit null", raw, ok)
	}
	if _, ok := envelope["updatedBy"]; ok {
		t.Error("approval config must not fabricate an updatedBy response field")
	}
	var storedRows int
	if err := database.Pool.QueryRow(context.Background(),
		`SELECT count(*) FROM approval_config WHERE org_id = 'org:1'`).Scan(&storedRows); err != nil {
		t.Fatal(err)
	}
	if storedRows != 0 {
		t.Errorf("GET defaults persisted %d rows, want no mutation", storedRows)
	}

	// Auth matrix: non-member and denied authorizer are forbidden; no token 401.
	if code, _ := itReq(t, srv, "/api/v1/tenants/acme/approval-config", "outsider"); code != http.StatusForbidden {
		t.Errorf("outsider GET: got %d, want 403", code)
	}
	if code, _ := itReq(t, srv, "/api/v1/tenants/acme/approval-config", ""); code != http.StatusUnauthorized {
		t.Errorf("no token GET: got %d, want 401", code)
	}
	srvDeny, _ := itServer(t, itAuthorizer{allow: map[string]bool{}})
	defer srvDeny.Close()
	if code, _ := itReq(t, srvDeny, "/api/v1/tenants/acme/approval-config", "good"); code != http.StatusForbidden {
		t.Errorf("denied GET: got %d, want 403", code)
	}
}

// TestUpdateApprovalConfigRoundTrip covers PUT -> GET persistence, audit
// row with before/after payload, outbox event, and 422 on invalid config.
func TestUpdateApprovalConfigRoundTrip(t *testing.T) {
	srv, database := itServer(t, allowAll())
	defer srv.Close()
	ctx := context.Background()

	config := types.ApprovalConfig{
		DefaultPolicy: types.ApprovalPolicyPeer,
		ApprovalTTL:   "48h",
		Thresholds: []types.ApprovalThreshold{
			{Kind: "cost", Gt: 1000, Policy: types.ApprovalPolicyPlatformAdmin},
		},
		ApproverGroups: []types.ApproverGroup{
			{Name: "sre", Subjects: []string{"user:a", "user:b"}},
		},
		AutoApprove: []types.AutoApproveRule{
			{Kind: "catalog_item", ItemIDs: []string{"item-1", "item-2"}},
		},
	}
	put := struct {
		Config types.ApprovalConfig `json:"config"`
	}{Config: config}
	code, body := itPut(t, srv, "/api/v1/tenants/acme/approval-config", "good", put)
	if code != http.StatusOK {
		t.Fatalf("PUT: %d %s", code, body)
	}
	rec := decodeConfig(t, body)
	if rec.UpdatedAt == nil {
		t.Error("PUT response updatedAt must be set")
	}
	if !reflect.DeepEqual(rec.Config, config) {
		t.Errorf("PUT response config = %+v, want exact canonical config %+v", rec.Config, config)
	}

	// GET round-trip returns every stored field without UI-model translation.
	code, body = itReq(t, srv, "/api/v1/tenants/acme/approval-config", "good")
	if code != http.StatusOK {
		t.Fatalf("GET after PUT: %d %s", code, body)
	}
	got := decodeConfig(t, body)
	if !reflect.DeepEqual(got.Config, config) || got.UpdatedAt == nil {
		t.Errorf("GET after PUT = %+v, want %+v with updatedAt", got, config)
	}

	// Audit row: approvals.config.updated with before (defaults) / after.
	var action string
	var payload []byte
	err := database.Pool.QueryRow(ctx,
		`SELECT action, payload FROM audit_events WHERE org_id = 'org:1' AND object_type = 'approval_config'`,
	).Scan(&action, &payload)
	if err != nil {
		t.Fatalf("audit row: %v", err)
	}
	if action != types.EventApprovalConfigUpdated {
		t.Errorf("audit action = %q, want %q", action, types.EventApprovalConfigUpdated)
	}
	var ap types.ApprovalConfigPayload
	if err := json.Unmarshal(payload, &ap); err != nil {
		t.Fatal(err)
	}
	if ap.Before == nil || ap.Before.DefaultPolicy != types.ApprovalPolicyAuto {
		t.Errorf("before = %+v, want defaults", ap.Before)
	}
	if ap.After == nil || ap.After.DefaultPolicy != types.ApprovalPolicyPeer {
		t.Errorf("after = %+v, want peer config", ap.After)
	}

	// Outbox row for the same event.
	var eventType string
	err = database.Pool.QueryRow(ctx,
		`SELECT event_type FROM outbox WHERE org_id = 'org:1' AND event_type = $1`,
		types.EventApprovalConfigUpdated).Scan(&eventType)
	if err != nil {
		t.Fatalf("outbox row: %v", err)
	}

	// Second PUT replaces rather than merges the record. Omitted optional
	// arrays clear their previous contents, and audit before/after is exact.
	before := rec.Config
	config.DefaultPolicy = types.ApprovalPolicyPlatformAdmin
	config.ApprovalTTL = "24h"
	config.Thresholds = nil
	config.ApproverGroups = nil
	config.AutoApprove = nil
	put.Config = config
	code, body = itPut(t, srv, "/api/v1/tenants/acme/approval-config", "good", put)
	if code != http.StatusOK {
		t.Fatalf("second PUT: %d %s", code, body)
	}
	rec = decodeConfig(t, body)
	if !reflect.DeepEqual(rec.Config, config) {
		t.Errorf("replacement PUT config = %+v, want %+v", rec.Config, config)
	}
	code, body = itReq(t, srv, "/api/v1/tenants/acme/approval-config", "good")
	if code != http.StatusOK {
		t.Fatalf("GET after replacement: %d %s", code, body)
	}
	if got := decodeConfig(t, body); !reflect.DeepEqual(got.Config, config) {
		t.Errorf("stored replacement = %+v, want %+v", got.Config, config)
	}
	err = database.Pool.QueryRow(ctx,
		`SELECT payload FROM audit_events WHERE org_id = 'org:1' AND object_type = 'approval_config'
		 AND payload->'after'->>'approvalTtl' = '24h'`).Scan(&payload)
	if err != nil {
		t.Fatal(err)
	}
	ap = types.ApprovalConfigPayload{}
	if err := json.Unmarshal(payload, &ap); err != nil {
		t.Fatal(err)
	}
	if ap.Before == nil || !reflect.DeepEqual(*ap.Before, before) {
		t.Errorf("second before = %+v, want %+v", ap.Before, before)
	}
	if ap.After == nil || !reflect.DeepEqual(*ap.After, config) {
		t.Errorf("second after = %+v, want %+v", ap.After, config)
	}

	// Invalid config is rejected with 422 and writes nothing.
	bad := map[string]any{"config": map[string]any{"defaultPolicy": "magic", "approvalTtl": "48h"}}
	code, body = itPut(t, srv, "/api/v1/tenants/acme/approval-config", "good", bad)
	if code != http.StatusUnprocessableEntity {
		t.Errorf("invalid PUT: got %d %s, want 422", code, body)
	}
	var n int
	if err := database.Pool.QueryRow(ctx,
		`SELECT count(*) FROM audit_events WHERE org_id = 'org:1' AND object_type = 'approval_config'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("audit rows = %d, want 2 (invalid PUT must not write)", n)
	}
}

func TestUpdateApprovalConfigRejectsLegacyAndInvalidBodies(t *testing.T) {
	srv, database := itServer(t, allowAll())
	defer srv.Close()
	ctx := context.Background()
	canonical := types.ApprovalConfig{DefaultPolicy: types.ApprovalPolicyPeer, ApprovalTTL: "48h"}
	seed := struct {
		Config types.ApprovalConfig `json:"config"`
	}{Config: canonical}
	if code, body := itPut(t, srv, "/api/v1/tenants/acme/approval-config", "good", seed); code != http.StatusOK {
		t.Fatalf("seed canonical config: %d %s", code, body)
	}

	tests := []struct {
		name string
		body string
	}{
		{name: "missing config envelope", body: `{}`},
		{name: "flattened UI body", body: `{"defaultPolicy":"peer","approvalTtl":"48h","thresholds":[]}`},
		{name: "action threshold fields", body: `{"config":{"defaultPolicy":"peer","approvalTtl":"48h","thresholds":[{"kind":"cost","gt":1,"policy":"peer","action":"deploy","approvalsRequired":1}]}}`},
		{name: "legacy auto approve name", body: `{"config":{"defaultPolicy":"peer","approvalTtl":"48h","autoApproveRules":[]}}`},
		{name: "string approver groups", body: `{"config":{"defaultPolicy":"peer","approvalTtl":"48h","approverGroups":["tenant-acme/platform-team"]}}`},
		{name: "fabricated update actor", body: `{"config":{"defaultPolicy":"peer","approvalTtl":"48h","updatedBy":"user:a"}}`},
		{name: "unknown default policy", body: `{"config":{"defaultPolicy":"magic","approvalTtl":"48h"}}`},
		{name: "malformed TTL", body: `{"config":{"defaultPolicy":"peer","approvalTtl":"soon"}}`},
		{name: "zero TTL", body: `{"config":{"defaultPolicy":"peer","approvalTtl":"0s"}}`},
		{name: "negative TTL", body: `{"config":{"defaultPolicy":"peer","approvalTtl":"-1h"}}`},
		{name: "negative threshold", body: `{"config":{"defaultPolicy":"peer","approvalTtl":"48h","thresholds":[{"kind":"cost","gt":-1,"policy":"peer"}]}}`},
		{name: "group without subjects", body: `{"config":{"defaultPolicy":"peer","approvalTtl":"48h","approverGroups":[{"name":"sre","subjects":[]}]}}`},
		{name: "auto approve without items", body: `{"config":{"defaultPolicy":"peer","approvalTtl":"48h","autoApprove":[{"kind":"catalog_item","itemIds":[]}]}}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, body := itPutRaw(t, srv, "/api/v1/tenants/acme/approval-config", "good", tc.body)
			if code != http.StatusUnprocessableEntity {
				t.Errorf("invalid PUT: got %d %s, want 422", code, body)
			}
		})
	}

	for _, tc := range []struct {
		name  string
		query string
	}{
		{name: "stored config", query: `SELECT count(*) FROM approval_config WHERE org_id = 'org:1'`},
		{name: "audit events", query: `SELECT count(*) FROM audit_events WHERE org_id = 'org:1' AND object_type = 'approval_config'`},
		{name: "outbox events", query: `SELECT count(*) FROM outbox WHERE org_id = 'org:1' AND event_type = 'approvals.config.updated'`},
	} {
		var count int
		if err := database.Pool.QueryRow(ctx, tc.query).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Errorf("%s count = %d, want only the valid seed write", tc.name, count)
		}
	}
	code, body := itReq(t, srv, "/api/v1/tenants/acme/approval-config", "good")
	if code != http.StatusOK {
		t.Fatalf("GET after invalid writes: %d %s", code, body)
	}
	if got := decodeConfig(t, body); !reflect.DeepEqual(got.Config, canonical) {
		t.Errorf("invalid writes changed stored config to %+v, want %+v", got.Config, canonical)
	}
}

// TestUpdateApprovalConfigAuthz covers write-side auth: non-member 403,
// authorizer-denied 403, unauthenticated 401.
func TestUpdateApprovalConfigAuthz(t *testing.T) {
	put := map[string]any{"config": map[string]any{"defaultPolicy": "peer", "approvalTtl": "48h"}}

	srv, database := itServer(t, allowAll())
	defer srv.Close()
	if code, body := itPut(t, srv, "/api/v1/tenants/acme/approval-config", "outsider", put); code != http.StatusForbidden {
		t.Errorf("outsider PUT: got %d %s, want 403", code, body)
	}
	if code, _ := itPut(t, srv, "/api/v1/tenants/acme/approval-config", "", put); code != http.StatusUnauthorized {
		t.Errorf("no token PUT: got %d, want 401", code)
	}

	// Authorizer denies platform_engineer (viewer-only principal).
	srvDeny, _ := itServer(t, itAuthorizer{allow: map[string]bool{}})
	defer srvDeny.Close()
	if code, _ := itPut(t, srvDeny, "/api/v1/tenants/acme/approval-config", "good", put); code != http.StatusForbidden {
		t.Errorf("denied PUT: got %d, want 403", code)
	}
	for _, query := range []string{
		`SELECT count(*) FROM approval_config WHERE org_id = 'org:1'`,
		`SELECT count(*) FROM audit_events WHERE org_id = 'org:1' AND object_type = 'approval_config'`,
		`SELECT count(*) FROM outbox WHERE org_id = 'org:1' AND event_type = 'approvals.config.updated'`,
	} {
		var count int
		if err := database.Pool.QueryRow(context.Background(), query).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Errorf("denied writes mutated state: %s returned %d", query, count)
		}
	}
}

// TestApprovalConfigUnknownOrg maps tenancy resolution failure to 404.
func TestApprovalConfigUnknownOrg(t *testing.T) {
	srv, _ := itServer(t, allowAll())
	defer srv.Close()
	// "ghost" is in the drifter token but not resolvable by itTenants.
	if code, _ := itReq(t, srv, "/api/v1/tenants/ghost/approval-config", "drifter"); code != http.StatusNotFound {
		t.Errorf("unknown org GET: got %d, want 404", code)
	}
	put := struct {
		Config types.ApprovalConfig `json:"config"`
	}{Config: DefaultConfig()}
	if code, body := itPut(t, srv, "/api/v1/tenants/ghost/approval-config", "drifter", put); code != http.StatusNotFound {
		t.Errorf("unknown org PUT: got %d %s, want 404", code, body)
	}
}

// TestApprovalConfigRelations asserts the exact authz relation each route
// checks: GET gates on viewer, PUT on platform_engineer. The allowAll
// authorizer ignores relations, so without recording them a swapped relation
// would pass the other tests silently.
func TestApprovalConfigRelations(t *testing.T) {
	var seen []string
	az := allowAll()
	az.seen = &seen
	srv, _ := itServer(t, az)
	defer srv.Close()

	if code, body := itReq(t, srv, "/api/v1/tenants/acme/approval-config", "good"); code != http.StatusOK {
		t.Fatalf("GET: %d %s", code, body)
	}
	put := map[string]any{"config": map[string]any{"defaultPolicy": "peer", "approvalTtl": "48h"}}
	if code, body := itPut(t, srv, "/api/v1/tenants/acme/approval-config", "good", put); code != http.StatusOK {
		t.Fatalf("PUT: %d %s", code, body)
	}

	want := []string{
		"tenant_read organization:1",
		"approvals_manage organization:1",
	}
	if len(seen) != len(want) {
		t.Fatalf("checks = %v, want %v", seen, want)
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Errorf("check[%d] = %q, want %q", i, seen[i], want[i])
		}
	}
}
