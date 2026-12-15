//go:build integration

package clusterregistry

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/inventory"
	"github.com/7K-Inari/inari-server/internal/kubeproxy"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/7K-Inari/inari-server/internal/types"
)

type itValidator struct{}

// itValidator maps test tokens to identities: "good" belongs to acme+acme2,
// "outsider" to an unrelated org; anything else is rejected.
func (itValidator) Validate(_ context.Context, raw string) (*authn.Identity, error) {
	switch raw {
	case "good":
		return &authn.Identity{Subject: "user-1", Organizations: []string{"acme", "acme2"}}, nil
	case "outsider":
		return &authn.Identity{Subject: "user-2", Organizations: []string{"other"}}, nil
	}
	return nil, errInvalidTestToken
}

var errInvalidTestToken = errors.New("invalid token")

type itAuthorizer struct{ allow bool }

func (a itAuthorizer) Check(context.Context, string, string, string) (bool, error) {
	return a.allow, nil
}
func (a itAuthorizer) ListObjects(context.Context, string, string, string) ([]string, error) {
	return nil, nil
}

// itViewerAuthorizer grants tenant.read only: an org member whose role
// bundle lacks clusters.register (e.g. built-in viewer/editor).
type itViewerAuthorizer struct{}

func (itViewerAuthorizer) Check(_ context.Context, _, relation, _ string) (bool, error) {
	return relation == authz.RelationTenantRead, nil
}
func (itViewerAuthorizer) ListObjects(context.Context, string, string, string) ([]string, error) {
	return nil, nil
}

// itRoleAuthorizer grants exactly the FGA relations of one built-in role's
// seeded permission bundle (the cluster-surface companion of the tenancy
// persona matrix in run d701e2ba's follow-up).
type itRoleAuthorizer struct{ allowed map[string]bool }

func itAuthorizerForBuiltinRole(role string) itRoleAuthorizer {
	allowed := map[string]bool{}
	for _, slug := range authz.BuiltinRolePermissions(role) {
		rel, ok := authz.PermissionRelation(slug)
		if !ok {
			panic("catalog drift: unknown slug " + slug)
		}
		allowed[rel] = true
	}
	return itRoleAuthorizer{allowed: allowed}
}

func (a itRoleAuthorizer) Check(_ context.Context, _, relation, _ string) (bool, error) {
	return a.allowed[relation], nil
}
func (a itRoleAuthorizer) ListObjects(context.Context, string, string, string) ([]string, error) {
	return nil, nil
}

type itTenants map[string]*types.Organization

func (t itTenants) GetTenant(_ context.Context, slug string) (*types.Organization, error) {
	if o, ok := t[slug]; ok {
		return o, nil
	}
	return nil, tenancy.ErrOrgNotFound
}

type itClients struct{}

func (itClients) CreateClusterClient(context.Context, string) (string, error) {
	return "cluster-x", nil
}
func (itClients) ClusterClientSecret(context.Context, string) (string, error) { return "s", nil }
func (itClients) DisableClient(context.Context, string) error                 { return nil }
func (itClients) CreateTunnelClient(_ context.Context, id string) (string, error) {
	return "tunnel-" + id, nil
}
func (itClients) CreateClusterDexClient(_ context.Context, id, _ string, _ []string) (string, string, error) {
	return "cluster-" + id + "-dex", "dex-secret", nil
}

func itServer(t *testing.T, az authz.Authorizer) (*httptest.Server, *Service) {
	t.Helper()
	srv, svc, _ := itServerDB(t, az)
	return srv, svc
}

func itServerDB(t *testing.T, az authz.Authorizer) (*httptest.Server, *Service, *db.DB) {
	t.Helper()
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx,
		`INSERT INTO organizations (id, slug, display_name, keycloak_org_id) VALUES
		 ('org:1','acme','Acme','kc-1'), ('org:2','acme2','Acme2','kc-2')`); err != nil {
		t.Fatal(err)
	}
	svc := NewService(database, itClients{}, NewStore(), audit.NewStore(), time.Hour, false).
		WithInventoryStore(inventory.NewStore())
	h := NewHandler(svc, itTenants{
		"acme":  {ID: "org:1", Slug: "acme"},
		"acme2": {ID: "org:2", Slug: "acme2"},
	}, az, nil).
		WithAccessInfo("https://keycloak.example.com/realms/inari")
	router, api := httpserver.NewRouter(slog.Default(), itValidator{}, database)
	h.RegisterRoutes(api)
	return httptest.NewServer(router), svc, database
}

func itReq(t *testing.T, srv *httptest.Server, method, path, token, body string) (int, string) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, srv.URL+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func itCreate(t *testing.T, srv *httptest.Server, org, name string) string {
	t.Helper()
	code, body := itReq(t, srv, "POST", "/api/v1/tenants/"+org+"/clusters", "good", `{"name":`+quote(name)+`}`)
	if code != 200 {
		t.Fatalf("create cluster: %d %s", code, body)
	}
	var out struct {
		Cluster types.Cluster `json:"cluster"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	return out.Cluster.ID
}

func quote(s string) string { return `"` + s + `"` }

// TestClusterAPIAuthAndTenancy covers the REST security surface: bearer
// enforcement, org membership, OpenFGA denial, cross-tenant object access.
func TestClusterAPIAuthAndTenancy(t *testing.T) {
	srv, _ := itServer(t, itAuthorizer{allow: true})
	defer srv.Close()

	if code, _ := itReq(t, srv, "GET", "/api/v1/tenants/acme/clusters", "", ""); code != http.StatusUnauthorized {
		t.Errorf("no token: got %d, want 401", code)
	}
	if code, _ := itReq(t, srv, "GET", "/api/v1/tenants/acme/clusters", "junk", ""); code != http.StatusUnauthorized {
		t.Errorf("bad token: got %d, want 401", code)
	}
	if code, _ := itReq(t, srv, "GET", "/api/v1/tenants/acme/clusters", "outsider", ""); code != http.StatusForbidden {
		t.Errorf("non-member: got %d, want 403", code)
	}

	cid := itCreate(t, srv, "acme", "kind-dev")

	// Cross-tenant: caller is a member of acme2, but the cluster lives in
	// acme — object access by ID must not leak across tenants.
	for _, suffix := range []string{"", "/tokens", "/approve", "/revoke"} {
		method := "GET"
		if suffix != "" {
			method = "POST"
		}
		if code, _ := itReq(t, srv, method, "/api/v1/tenants/acme2/clusters/"+cid+suffix, "good", ""); code != http.StatusNotFound {
			t.Errorf("cross-tenant %s %s: got %d, want 404", method, suffix, code)
		}
	}

	// Duplicate name conflicts; empty name fails validation.
	if code, _ := itReq(t, srv, "POST", "/api/v1/tenants/acme/clusters", "good", `{"name":"kind-dev"}`); code != http.StatusConflict {
		t.Errorf("duplicate name: got %d, want 409", code)
	}
	for _, tc := range []struct {
		name string
		body string
	}{
		{"name NUL", `{"name":"bad\u0000name"}`},
		{"label key NUL", `{"name":"label-key","labels":{"bad\u0000key":"value"}}`},
		{"label value NUL", `{"name":"label-value","labels":{"key":"bad\u0000value"}}`},
	} {
		if code, body := itReq(t, srv, "POST", "/api/v1/tenants/acme/clusters", "good", tc.body); code != http.StatusBadRequest {
			t.Errorf("%s: got %d %s, want 400", tc.name, code, body)
		}
	}
	if code, _ := itReq(t, srv, "POST", "/api/v1/tenants/acme/clusters", "good", `{"name":""}`); code == http.StatusOK {
		t.Error("empty name accepted")
	}
}

// TestClusterAPIToken verifies one-time token issuance over REST.
func TestClusterAPIToken(t *testing.T) {
	srv, _ := itServer(t, itAuthorizer{allow: true})
	defer srv.Close()
	cid := itCreate(t, srv, "acme", "c1")

	code, body := itReq(t, srv, "POST", "/api/v1/tenants/acme/clusters/"+cid+"/tokens", "good", "")
	if code != http.StatusOK {
		t.Fatalf("issue token: %d %s", code, body)
	}
	var tokOut struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal([]byte(body), &tokOut); err != nil {
		t.Fatal(err)
	}
	if tokOut.Token == "" {
		t.Fatal("empty plaintext token")
	}

	// The server-rendered install manifest endpoint was removed: the
	// inari-agent Helm chart is the single install source of truth.
	if code, _ := itReq(t, srv, "POST", "/api/v1/tenants/acme/clusters/"+cid+"/install-manifest", "good", ""); code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
		t.Errorf("install-manifest should be gone: got %d", code)
	}
}

// TestClusterAPIRevokeFlow verifies revocation blocks further token issuance
// and approval of non-pending clusters conflicts.
func TestClusterAPIRevokeFlow(t *testing.T) {
	srv, _ := itServer(t, itAuthorizer{allow: true})
	defer srv.Close()
	cid := itCreate(t, srv, "acme", "c1")

	if code, _ := itReq(t, srv, "POST", "/api/v1/tenants/acme/clusters/"+cid+"/revoke", "good", ""); code != http.StatusOK && code != http.StatusNoContent {
		t.Fatalf("revoke: %d", code)
	}
	if code, _ := itReq(t, srv, "POST", "/api/v1/tenants/acme/clusters/"+cid+"/tokens", "good", ""); code != http.StatusConflict {
		t.Errorf("token on revoked: got %d, want 409", code)
	}
	if code, _ := itReq(t, srv, "POST", "/api/v1/tenants/acme/clusters/"+cid+"/approve", "good", ""); code != http.StatusConflict {
		t.Errorf("approve non-pending: got %d, want 409", code)
	}
}

// TestClusterAPIAuthzDenied verifies OpenFGA denial maps to 403.
func TestClusterAccessInfo(t *testing.T) {
	srv, _ := itServer(t, itAuthorizer{allow: true})
	id := itCreate(t, srv, "acme", "prod-1")

	code, body := itReq(t, srv, "GET", "/api/v1/tenants/acme/clusters/"+id+"/access-info", "good", "")
	if code != 200 {
		t.Fatalf("access-info: %d %s", code, body)
	}
	var out struct {
		AccessInfo types.ClusterAccessInfo `json:"accessInfo"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	ai := out.AccessInfo
	if ai.IssuerURL != "https://keycloak.example.com/realms/inari" {
		t.Errorf("issuerUrl = %q", ai.IssuerURL)
	}
	if ai.KubectlClientID != "org-acme-kubectl" {
		t.Errorf("kubectlClientId = %q", ai.KubectlClientID)
	}
	if ai.Audience != "kubernetes" {
		t.Errorf("audience = %q", ai.Audience)
	}
	if ai.Organization != "acme" {
		t.Errorf("organization = %q", ai.Organization)
	}

	// Cross-tenant and unauthenticated access are denied.
	if code, _ := itReq(t, srv, "GET", "/api/v1/tenants/acme2/clusters/"+id+"/access-info", "good", ""); code != 404 {
		t.Errorf("cross-tenant = %d, want 404", code)
	}
	if code, _ := itReq(t, srv, "GET", "/api/v1/tenants/acme/clusters/"+id+"/access-info", "", ""); code != 401 {
		t.Errorf("unauthenticated = %d, want 401", code)
	}
}

func TestClusterAPIAuthzDenied(t *testing.T) {
	srv, _ := itServer(t, itAuthorizer{allow: false})
	defer srv.Close()
	if code, _ := itReq(t, srv, "GET", "/api/v1/tenants/acme/clusters", "good", ""); code != http.StatusForbidden {
		t.Errorf("authz denied: got %d, want 403", code)
	}
}

// TestClusterWriteRoutesForbiddenWithoutClustersRegister is the coded form
// of the live B7 check (run d701e2ba): a member whose role bundle lacks
// clusters.register can read the fleet but cannot register, delete, or
// decommission clusters.
func TestClusterWriteRoutesForbiddenWithoutClustersRegister(t *testing.T) {
	srv, _ := itServer(t, itViewerAuthorizer{})
	defer srv.Close()

	// Reads stay open with tenant.read.
	if code, body := itReq(t, srv, "GET", "/api/v1/tenants/acme/clusters", "good", ""); code != http.StatusOK {
		t.Fatalf("list clusters with tenant.read: got %d (%s), want 200", code, body)
	}

	forbidden := []struct{ method, path, body string }{
		{"POST", "/api/v1/tenants/acme/clusters", `{"name":"c1"}`},
		{"DELETE", "/api/v1/tenants/acme/clusters/00000000-0000-0000-0000-000000000000", ""},
		{"POST", "/api/v1/tenants/acme/clusters/00000000-0000-0000-0000-000000000000/decommission", `{}`},
	}
	for _, tc := range forbidden {
		if code, body := itReq(t, srv, tc.method, tc.path, "good", tc.body); code != http.StatusForbidden {
			t.Errorf("%s %s: got %d (%s), want 403", tc.method, tc.path, code, body)
		}
	}
}

// TestClusterAccessByBuiltinRole checks the cluster write surface per
// built-in role persona: operator (clusters.register in its bundle) passes
// the PEP on register/delete/decommission, editor and viewer are rejected
// with 403. Allowed-persona probes assert "not 403" because the downstream
// result depends on cluster state the probe does not control.
func TestClusterAccessByBuiltinRole(t *testing.T) {
	writes := []struct{ method, path, body string }{
		{"POST", "/api/v1/tenants/acme/clusters", `{"name":"pc1"}`},
		{"DELETE", "/api/v1/tenants/acme/clusters/00000000-0000-0000-0000-000000000000", ""},
		{"POST", "/api/v1/tenants/acme/clusters/00000000-0000-0000-0000-000000000000/decommission", `{}`},
	}

	t.Run("operator allowed", func(t *testing.T) {
		srv, _ := itServer(t, itAuthorizerForBuiltinRole(authz.BuiltinRoleOperator))
		defer srv.Close()
		for _, tc := range writes {
			if code, body := itReq(t, srv, tc.method, tc.path, "good", tc.body); code == http.StatusForbidden {
				t.Errorf("%s %s as operator: got 403 (%s), want the PEP to pass", tc.method, tc.path, body)
			}
		}
	})

	for _, role := range []string{authz.BuiltinRoleEditor, authz.BuiltinRoleViewer} {
		t.Run(role+" forbidden", func(t *testing.T) {
			srv, _ := itServer(t, itAuthorizerForBuiltinRole(role))
			defer srv.Close()
			for _, tc := range writes {
				if code, body := itReq(t, srv, tc.method, tc.path, "good", tc.body); code != http.StatusForbidden {
					t.Errorf("%s %s as %s: got %d (%s), want 403", tc.method, tc.path, role, code, body)
				}
			}
		})
	}
}

// TestClusterLifecycleFlow covers cordon/uncordon and the decommission
// ownership check (plan §5.11, §10).
func TestClusterLifecycleFlow(t *testing.T) {
	srv, svc := itServer(t, itAuthorizer{allow: true})
	defer srv.Close()
	ctx := context.Background()
	cid := itCreate(t, srv, "acme", "lc1")
	if err := svc.MarkRegistered(ctx, "user-1", cid, "cluster-x", "v1.30.0", "v1.5.0", nil); err != nil {
		t.Fatal(err)
	}

	base := "/api/v1/tenants/acme/clusters/" + cid
	if code, body := itReq(t, srv, "POST", base+"/cordon", "good", ""); code != http.StatusOK {
		t.Fatalf("cordon: %d %s", code, body)
	}
	c, err := svc.GetCluster(ctx, cid)
	if err != nil || c.State != types.ClusterStateCordoned {
		t.Fatalf("state = %v, %v; want cordoned", c.State, err)
	}
	if code, body := itReq(t, srv, "POST", base+"/uncordon", "good", ""); code != http.StatusOK {
		t.Fatalf("uncordon: %d %s", code, body)
	}
	if code, _ := itReq(t, srv, "POST", base+"/uncordon", "good", ""); code != http.StatusConflict {
		t.Errorf("uncordon from active: got %d, want 409", code)
	}
	if code, body := itReq(t, srv, "POST", base+"/decommission", "good", `{}`); code != http.StatusOK {
		t.Fatalf("decommission: %d %s", code, body)
	}
	c, err = svc.GetCluster(ctx, cid)
	if err != nil || c.State != types.ClusterStateDecommissioned {
		t.Fatalf("state = %v, %v; want decommissioned", c.State, err)
	}
	if code, _ := itReq(t, srv, "POST", base+"/cordon", "good", ""); code != http.StatusConflict {
		t.Errorf("cordon after decommission: got %d, want 409", code)
	}
}

// TestClusterDecommissionOwnershipBlock verifies that non-Inari-managed
// instances block the drain without force (§10).
func TestClusterDecommissionOwnershipBlock(t *testing.T) {
	srv, svc := itServer(t, itAuthorizer{allow: true})
	defer srv.Close()
	ctx := context.Background()
	cid := itCreate(t, srv, "acme", "lc2")
	if err := svc.MarkRegistered(ctx, "user-1", cid, "cluster-x", "v1.30.0", "v1.5.0", nil); err != nil {
		t.Fatal(err)
	}
	// Seed instances directly: one adopted, one observe-only.
	svc.WithInstanceLister(InstanceListerFunc(func(context.Context, string, string) ([]types.ResourceInstance, error) {
		return []types.ResourceInstance{
			{ID: "i1", ManagementMode: types.ManagementModeAdopt},
			{ID: "i2", ManagementMode: types.ManagementModeObserveOnly},
		}, nil
	}))
	base := "/api/v1/tenants/acme/clusters/" + cid
	if code, body := itReq(t, srv, "POST", base+"/decommission", "good", `{}`); code != http.StatusConflict {
		t.Fatalf("decommission with shared resources: got %d %s, want 409", code, body)
	}
	code, body := itReq(t, srv, "POST", base+"/decommission", "good", `{"force":true}`)
	if code != http.StatusOK {
		t.Fatalf("force decommission: %d %s", code, body)
	}
	var out struct {
		DrainedInstanceIDs []string `json:"drainedInstanceIds"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.DrainedInstanceIDs) != 1 || out.DrainedInstanceIDs[0] != "i1" {
		t.Errorf("drained = %v, want [i1]", out.DrainedInstanceIDs)
	}
	_ = ctx
}

// TestClusterAPIDelete verifies cancel-pending-registration semantics:
// 204 on a pending cluster (row removed, tokens burned), 409 once
// registered, 404 on unknown or already-deleted IDs.
func TestClusterAPIDelete(t *testing.T) {
	srv, svc := itServer(t, itAuthorizer{allow: true})
	defer srv.Close()
	ctx := context.Background()

	// Unknown ID -> 404.
	if code, _ := itReq(t, srv, "DELETE", "/api/v1/tenants/acme/clusters/cluster:nope", "good", ""); code != http.StatusNotFound {
		t.Errorf("unknown id: got %d, want 404", code)
	}

	// Pending cluster with an unconsumed token -> 204, row gone, token burned.
	cid := itCreate(t, srv, "acme", "del-pending")
	if code, body := itReq(t, srv, "POST", "/api/v1/tenants/acme/clusters/"+cid+"/tokens", "good", ""); code != http.StatusOK {
		t.Fatalf("issue token: %d %s", code, body)
	}
	if code, body := itReq(t, srv, "DELETE", "/api/v1/tenants/acme/clusters/"+cid, "good", ""); code != http.StatusNoContent {
		t.Fatalf("delete pending: got %d %s, want 204", code, body)
	}
	if _, err := svc.GetCluster(ctx, cid); !errors.Is(err, ErrClusterNotFound) {
		t.Errorf("cluster still present after delete: %v", err)
	}
	if code, _ := itReq(t, srv, "DELETE", "/api/v1/tenants/acme/clusters/"+cid, "good", ""); code != http.StatusNotFound {
		t.Errorf("delete again: got %d, want 404", code)
	}

	// Registered cluster -> 409 and the row survives.
	cid = itCreate(t, srv, "acme", "del-registered")
	if err := svc.MarkRegistered(ctx, "user-1", cid, "cluster-x", "v1.30.0", "v1.5.0", nil); err != nil {
		t.Fatal(err)
	}
	if code, body := itReq(t, srv, "DELETE", "/api/v1/tenants/acme/clusters/"+cid, "good", ""); code != http.StatusConflict {
		t.Fatalf("delete registered: got %d %s, want 409", code, body)
	}
	if _, err := svc.GetCluster(ctx, cid); err != nil {
		t.Errorf("registered cluster removed by delete: %v", err)
	}
}

// TestClusterAPITokenListAndRevoke covers listing active registration tokens
// and revoking them (Settings §2 token routes).
func TestClusterAPITokenListAndRevoke(t *testing.T) {
	srv, _, database := itServerDB(t, itAuthorizer{allow: true})
	defer srv.Close()
	ctx := context.Background()
	cid := itCreate(t, srv, "acme", "tok1")
	base := "/api/v1/tenants/acme/clusters/" + cid + "/tokens"

	issue := func() string {
		code, body := itReq(t, srv, "POST", base, "good", "")
		if code != http.StatusOK {
			t.Fatalf("issue token: %d %s", code, body)
		}
		var out struct {
			Record types.RegistrationToken `json:"record"`
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(err)
		}
		return out.Record.ID
	}
	t1, t2 := issue(), issue()

	list := func() []types.RegistrationToken {
		code, body := itReq(t, srv, "GET", base, "good", "")
		if code != http.StatusOK {
			t.Fatalf("list tokens: %d %s", code, body)
		}
		var out struct {
			Tokens []types.RegistrationToken `json:"tokens"`
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(err)
		}
		return out.Tokens
	}

	tokens := list()
	if len(tokens) != 2 {
		t.Fatalf("active tokens = %d, want 2", len(tokens))
	}
	// Metadata only: no token hash or plaintext field in the response.
	code, body := itReq(t, srv, "GET", base, "good", "")
	if code == http.StatusOK && (strings.Contains(body, "tokenHash") || strings.Contains(body, "hash")) {
		t.Errorf("token list leaks hash material: %s", body)
	}

	// Revoke one.
	if code, body := itReq(t, srv, "DELETE", base+"/"+t1, "good", ""); code != http.StatusOK && code != http.StatusNoContent {
		t.Fatalf("revoke: %d %s", code, body)
	}
	if tokens := list(); len(tokens) != 1 || tokens[0].ID != t2 {
		t.Errorf("after revoke: %+v, want only %s", tokens, t2)
	}

	// Idempotent: re-revoke the burned token is a no-op success.
	if code, _ := itReq(t, srv, "DELETE", base+"/"+t1, "good", ""); code != http.StatusOK && code != http.StatusNoContent {
		t.Errorf("re-revoke: got %d, want 200/204", code)
	}
	// Unknown token 404s.
	if code, _ := itReq(t, srv, "DELETE", base+"/00000000-0000-0000-0000-000000000000", "good", ""); code != http.StatusNotFound {
		t.Errorf("unknown token: got %d, want 404", code)
	}

	// Cross-tenant: acme2 cannot see or burn acme's tokens.
	other := "/api/v1/tenants/acme2/clusters/" + cid + "/tokens"
	if code, _ := itReq(t, srv, "GET", other, "good", ""); code != http.StatusNotFound {
		t.Errorf("cross-tenant list: got %d, want 404", code)
	}
	if code, _ := itReq(t, srv, "DELETE", other+"/"+t2, "good", ""); code != http.StatusNotFound {
		t.Errorf("cross-tenant revoke: got %d, want 404", code)
	}

	// Outsider (no acme claim) is rejected at coarse PEP.
	if code, _ := itReq(t, srv, "GET", base, "outsider", ""); code != http.StatusForbidden {
		t.Errorf("outsider list: got %d, want 403", code)
	}

	// token.revoked is audited exactly once (the re-revoke is a no-op).
	events, err := audit.NewStore().List(ctx, database.Pool, "org:1", 50)
	if err != nil {
		t.Fatal(err)
	}
	revocations := 0
	for _, e := range events {
		if e.Action == "token.revoked" && e.ObjectID == t1 {
			revocations++
		}
	}
	if revocations != 1 {
		t.Errorf("token.revoked audit rows = %d, want 1", revocations)
	}
}

// itGatewayServer builds the handler with the kubectl-gateway wiring
// (kubeproxy public URL, static flag, DB-backed tunnel liveness).
func itGatewayServer(t *testing.T, az authz.Authorizer, flags kubeproxy.FlagEvaluator, publicURL string) (*httptest.Server, *db.DB) {
	t.Helper()
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx,
		`INSERT INTO organizations (id, slug, display_name, keycloak_org_id) VALUES
		 ('org:1','acme','Acme','kc-1'), ('org:2','acme2','Acme2','kc-2')`); err != nil {
		t.Fatal(err)
	}
	svc := NewService(database, itClients{}, NewStore(), audit.NewStore(), time.Hour, false)
	h := NewHandler(svc, itTenants{
		"acme":  {ID: "org:1", Slug: "acme"},
		"acme2": {ID: "org:2", Slug: "acme2"},
	}, az, nil).
		WithAccessInfo("https://keycloak.example.com/realms/inari").
		WithKubectlGateway(publicURL, flags, kubeproxy.NewLivenessReader(database.Pool, 0))
	router, api := httpserver.NewRouter(slog.Default(), itValidator{}, database)
	h.RegisterRoutes(api)
	return httptest.NewServer(router), database
}

func TestClusterAccessInfoGatewayFields(t *testing.T) {
	srv, database := itGatewayServer(t, itAuthorizer{allow: true},
		kubeproxy.StaticFlagEvaluator{Enabled: true}, "https://proxy.example.com")
	id := itCreate(t, srv, "acme", "prod-1")

	get := func() types.ClusterAccessInfo {
		t.Helper()
		code, body := itReq(t, srv, "GET", "/api/v1/tenants/acme/clusters/"+id+"/access-info", "good", "")
		if code != 200 {
			t.Fatalf("access-info: %d %s", code, body)
		}
		var out struct {
			AccessInfo types.ClusterAccessInfo `json:"accessInfo"`
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(err)
		}
		return out.AccessInfo
	}

	ai := get()
	if !ai.KubectlAccessEnabled {
		t.Error("kubectlAccessEnabled = false with the flag on")
	}
	wantProxy := "https://proxy.example.com/api/v1/tenants/acme/clusters/" + id + "/proxy"
	if ai.ProxyURL != wantProxy {
		t.Errorf("proxyUrl = %q, want %q", ai.ProxyURL, wantProxy)
	}
	if ai.TunnelAvailable {
		t.Error("tunnelAvailable = true with no heartbeat row")
	}
	if !strings.Contains(ai.TunnelUnavailableReason, "tunnel agent") {
		t.Errorf("tunnelUnavailableReason = %q", ai.TunnelUnavailableReason)
	}

	// A fresh heartbeat row flips tunnelAvailable (kubeproxy writes it).
	if _, err := database.Pool.Exec(context.Background(),
		`INSERT INTO cluster_tunnel_heartbeats (cluster_id) VALUES ($1)`, id); err != nil {
		t.Fatal(err)
	}
	ai = get()
	if !ai.TunnelAvailable {
		t.Error("tunnelAvailable = false with a fresh heartbeat row")
	}
	if ai.TunnelUnavailableReason != "" {
		t.Errorf("tunnelUnavailableReason = %q, want empty", ai.TunnelUnavailableReason)
	}
}

func TestClusterAccessInfoFlagOff(t *testing.T) {
	srv, _ := itGatewayServer(t, itAuthorizer{allow: true},
		kubeproxy.StaticFlagEvaluator{Enabled: false}, "https://proxy.example.com")
	id := itCreate(t, srv, "acme", "prod-1")
	code, body := itReq(t, srv, "GET", "/api/v1/tenants/acme/clusters/"+id+"/access-info", "good", "")
	if code != 200 {
		t.Fatalf("access-info: %d %s", code, body)
	}
	var out struct {
		AccessInfo types.ClusterAccessInfo `json:"accessInfo"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	if out.AccessInfo.KubectlAccessEnabled {
		t.Error("kubectlAccessEnabled = true with the flag off")
	}
	if !strings.Contains(out.AccessInfo.TunnelUnavailableReason, "disabled by platform policy") {
		t.Errorf("tunnelUnavailableReason = %q", out.AccessInfo.TunnelUnavailableReason)
	}
}

func TestClusterKubeconfig(t *testing.T) {
	srv, _ := itGatewayServer(t, itAuthorizer{allow: true},
		kubeproxy.StaticFlagEvaluator{Enabled: true}, "https://proxy.example.com")
	id := itCreate(t, srv, "acme", "prod-1")

	// Gateway mode (default): proxy URL, secret-free exec credential.
	code, body := itReq(t, srv, "GET", "/api/v1/tenants/acme/clusters/"+id+"/kubeconfig", "good", "")
	if code != 200 {
		t.Fatalf("kubeconfig: %d %s", code, body)
	}
	for _, want := range []string{
		"current-context: acme-" + id,
		"server: https://proxy.example.com/api/v1/tenants/acme/clusters/" + id + "/proxy",
		"command: kubelogin",
		"org-acme-kubectl",
		"device-code",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("kubeconfig missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "token:") {
		t.Error("kubeconfig must be secret-free")
	}

	// Direct mode requires --server.
	if code, _ := itReq(t, srv, "GET", "/api/v1/tenants/acme/clusters/"+id+"/kubeconfig?mode=direct", "good", ""); code != 422 {
		t.Errorf("direct without server = %d, want 422", code)
	}
	code, body = itReq(t, srv, "GET", "/api/v1/tenants/acme/clusters/"+id+"/kubeconfig?mode=direct&server=https://k8s.example.com:6443&grantType=authcode", "good", "")
	if code != 200 {
		t.Fatalf("direct kubeconfig: %d %s", code, body)
	}
	if !strings.Contains(body, "server: https://k8s.example.com:6443") || !strings.Contains(body, "authcode") {
		t.Errorf("direct kubeconfig wrong:\n%s", body)
	}

	// Cross-tenant and unauthenticated denied.
	if code, _ := itReq(t, srv, "GET", "/api/v1/tenants/acme2/clusters/"+id+"/kubeconfig", "good", ""); code != 404 {
		t.Errorf("cross-tenant = %d, want 404", code)
	}
	if code, _ := itReq(t, srv, "GET", "/api/v1/tenants/acme/clusters/"+id+"/kubeconfig", "", ""); code != 401 {
		t.Errorf("unauthenticated = %d, want 401", code)
	}
}

func TestClusterKubeconfigGatewayUndeployed(t *testing.T) {
	srv, _ := itGatewayServer(t, itAuthorizer{allow: true},
		kubeproxy.StaticFlagEvaluator{Enabled: true}, "")
	id := itCreate(t, srv, "acme", "prod-1")
	if code, _ := itReq(t, srv, "GET", "/api/v1/tenants/acme/clusters/"+id+"/kubeconfig", "good", ""); code != 503 {
		t.Errorf("gateway kubeconfig with no public URL = %d, want 503", code)
	}
}

func TestClusterKubeconfigFlagOff410(t *testing.T) {
	srv, _ := itGatewayServer(t, itAuthorizer{allow: true},
		kubeproxy.StaticFlagEvaluator{Enabled: false}, "https://proxy.example.com")
	id := itCreate(t, srv, "acme", "prod-1")
	if code, _ := itReq(t, srv, "GET", "/api/v1/tenants/acme/clusters/"+id+"/kubeconfig", "good", ""); code != 410 {
		t.Errorf("kubeconfig with flag off = %d, want 410", code)
	}
}

// TestClusterCreateBindsDefaultBaseline pins the Feature A registration
// binding (plan §4): a new cluster binds to the org's default platform
// repo when one exists at create time; without a registry row the column
// stays NULL (readers fall back to the org default).
func TestClusterRebindBaseline(t *testing.T) {
	srv, _, database := itServerDB(t, itAuthorizer{allow: true})
	defer srv.Close()
	ctx := context.Background()

	// Seed two platform repos.
	repo1 := "01JTESTBASELINEREPO000000001"
	repo2 := "01JTESTBASELINEREPO000000002"
	for _, id := range []string{repo1, repo2} {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO tenant_git_repos
			(id, org_id, name, repo, provider, scope, commit_policy, base_branch, is_default)
			VALUES ($1, 'org:1', $2, $3, 'github', 'platform', 'direct', 'main', false)`, id, "repo-"+id, "acme/state-"+id); err != nil {
			t.Fatal(err)
		}
	}
	// Make repo1 the default.
	if _, err := database.Pool.Exec(ctx, `UPDATE tenant_git_repos SET is_default = true WHERE id = $1`, repo1); err != nil {
		t.Fatal(err)
	}

	clusterID := itCreate(t, srv, "acme", "rebind-me")

	// Initially bound to repo1 (default).
	var bound string
	if err := database.Pool.QueryRow(ctx, `SELECT baseline_repo_id FROM clusters WHERE id = $1`, clusterID).Scan(&bound); err != nil {
		t.Fatal(err)
	}
	if bound != repo1 {
		t.Fatalf("initial binding = %q, want %q", bound, repo1)
	}

	// Rebind to repo2.
	code, body := itReq(t, srv, "POST", "/api/v1/tenants/acme/clusters/"+clusterID+"/rebind-baseline", "good", `{"repoId":"`+repo2+`"}`)
	if code != http.StatusOK {
		t.Fatalf("rebind status = %d, want %d; body: %s", code, http.StatusOK, body)
	}

	// Verify binding updated.
	if err := database.Pool.QueryRow(ctx, `SELECT baseline_repo_id FROM clusters WHERE id = $1`, clusterID).Scan(&bound); err != nil {
		t.Fatal(err)
	}
	if bound != repo2 {
		t.Errorf("rebound binding = %q, want %q", bound, repo2)
	}
}

func TestClusterCreateBindsDefaultBaseline(t *testing.T) {
	srv, _, database := itServerDB(t, itAuthorizer{allow: true})
	defer srv.Close()
	ctx := context.Background()

	// No registry rows: NULL binding.
	unbound := itCreate(t, srv, "acme", "unbound")
	var baselineRepoID *string
	if err := database.Pool.QueryRow(ctx,
		`SELECT baseline_repo_id FROM clusters WHERE id = $1`, unbound).Scan(&baselineRepoID); err != nil {
		t.Fatal(err)
	}
	if baselineRepoID != nil {
		t.Errorf("unbound cluster baseline_repo_id = %v, want NULL", *baselineRepoID)
	}

	// Register a default platform repo, then create: bound at insert.
	repoID := "01JTESTBASELINEREPO000000000"
	if _, err := database.Pool.Exec(ctx, `INSERT INTO tenant_git_repos
		(id, org_id, name, repo, provider, scope, commit_policy, base_branch, is_default)
		VALUES ($1, 'org:1', 'baseline', 'acme/state', 'github', 'platform', 'direct', 'main', true)`, repoID); err != nil {
		t.Fatal(err)
	}
	bound := itCreate(t, srv, "acme", "bound")
	if err := database.Pool.QueryRow(ctx,
		`SELECT baseline_repo_id FROM clusters WHERE id = $1`, bound).Scan(&baselineRepoID); err != nil {
		t.Fatal(err)
	}
	if baselineRepoID == nil || *baselineRepoID != repoID {
		t.Errorf("bound cluster baseline_repo_id = %v, want %q", baselineRepoID, repoID)
	}
}
