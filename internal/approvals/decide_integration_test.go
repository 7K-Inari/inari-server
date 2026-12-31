//go:build integration

package approvals

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/types"
)

// decideGrants resolves canonical ModelV2 permissions per subject for the
// decide harness (platform-admin floor clusters.register; decide floor approvals.manage).
type decideGrants map[string][]string

func (r decideGrants) Check(_ context.Context, request authz.CheckRequest) (bool, error) {
	permission := ""
	switch request.Action {
	case "approvals.policies.manage", "approvals.requests.decide":
		permission = authz.PermApprovalsManage
	case "clusters.register":
		permission = authz.PermClustersRegister
	default:
		return false, nil
	}
	return slices.Contains(r[request.Subject.UserID], permission), nil
}

func (r decideGrants) BatchCheck(ctx context.Context, request authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
	decisions := make([]authz.BatchCheckDecision, 0, len(request.Candidates))
	for _, candidate := range request.Candidates {
		allowed, err := r.Check(ctx, authz.CheckRequest{OrgID: request.OrgID, Subject: request.Subject, Action: request.Action, Resource: candidate})
		if err != nil {
			return nil, err
		}
		decisions = append(decisions, authz.BatchCheckDecision{Resource: candidate, Allowed: allowed})
	}
	return decisions, nil
}

type decideItems struct{ item *types.CatalogItem }

func (d decideItems) GetItemByID(context.Context, string) (*types.CatalogItem, error) {
	return d.item, nil
}

// itDecideServer wires the full decide authorization chain: platform
// authorizer, ModelV2 authorizer, and item resolver.
func itDecideServer(t *testing.T, az itAuthorizer, grants decideGrants, items ItemResolver) (*httptest.Server, *db.DB) {
	t.Helper()
	database := itDB(t)
	if _, err := database.Pool.Exec(context.Background(),
		`INSERT INTO organizations (id, slug, display_name, keycloak_org_id) VALUES
		 ('org:1','acme','Acme','kc-1'), ('org:3','other','Other','kc-3')`); err != nil {
		t.Fatal(err)
	}
	base := NewService(database, NewStore(database), audit.NewStore(), items).WithPlatformChecker(az)
	svc, err := NewSemanticService(base, grants)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(svc, itTenants{
		"acme":  {ID: "org:1", Slug: "acme"},
		"other": {ID: "org:3", Slug: "other"},
	}, az)
	router, api := httpserver.NewRouter(slog.Default(), itValidator{}, database)
	h.RegisterRoutes(api)
	return httptest.NewServer(router), database
}

func itDecide(t *testing.T, srv *httptest.Server, org, id, token string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost,
		srv.URL+"/api/v1/tenants/"+org+"/approvals/"+id+"/decide",
		bytes.NewReader([]byte(`{"approve":true}`)))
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
	var b bytes.Buffer
	_, _ = b.ReadFrom(resp.Body)
	return resp.StatusCode, b.String()
}

func itCancel(t *testing.T, srv *httptest.Server, org, id, token string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost,
		srv.URL+"/api/v1/tenants/"+org+"/approvals/"+id+"/cancel", nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var b bytes.Buffer
	_, _ = b.ReadFrom(resp.Body)
	return resp.StatusCode, b.String()
}

// itSeedRequest inserts an approval request with an explicit requester and
// action ("" = catalog approval). Returns the generated id.
func itSeedRequest(t *testing.T, database *db.DB, orgID, itemID, action, requester string) string {
	t.Helper()
	var id string
	err := database.Pool.QueryRow(context.Background(),
		`INSERT INTO approval_requests (org_id, item_id, version, cluster_id, spec, requester, action, name, expires_at)
		 VALUES ($1, NULLIF($2, ''), '', NULL, '{}', $3, $4, 'req', $5) RETURNING id`,
		orgID, itemID, requester, action, time.Now().Add(time.Hour)).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// TestDecideLifecycleFrozenOrg covers the legacy handler's issue #74 fallback:
// when its primary organization check fails, decide must authorize through the
// separate platform org_creator check or a fresh canonical ModelV2 grant.
func TestDecideLifecycleFrozenOrg(t *testing.T) {
	denyAll := itAuthorizer{allow: map[string]bool{}}
	platformOnly := itAuthorizer{allow: map[string]bool{authz.ObjectPlatform: true}}

	t.Run("org-admin approves via ModelV2 grant after the primary check fails", func(t *testing.T) {
		srv, database := itDecideServer(t, denyAll, decideGrants{"user-3": {authz.PermApprovalsManage, authz.PermClustersRegister}}, nil)
		defer srv.Close()
		id := itSeedRequest(t, database, "org:1", "", types.ApprovalActionTenantDecommission, "user:req-1")
		code, body := itDecide(t, srv, "acme", id, "acme-only")
		if code != http.StatusOK {
			t.Fatalf("org-admin decide = %d: %s", code, body)
		}
		var out struct {
			Approval types.ApprovalRequest `json:"approval"`
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(err)
		}
		if out.Approval.State != types.ApprovalStateApproved {
			t.Errorf("state = %q, want approved", out.Approval.State)
		}
	})

	t.Run("platform-admin approves via org_creator", func(t *testing.T) {
		var seen []string
		az := itAuthorizer{allow: platformOnly.allow, seen: &seen}
		srv, database := itDecideServer(t, az, decideGrants{}, nil)
		defer srv.Close()
		id := itSeedRequest(t, database, "org:1", "", types.ApprovalActionTenantDecommission, "user:req-1")
		// "outsider" (user-2) is not a member of acme and holds no organization grant.
		code, body := itDecide(t, srv, "acme", id, "outsider")
		if code != http.StatusOK {
			t.Fatalf("platform-admin decide = %d: %s", code, body)
		}
		want := authz.RelationOrgCreator + " " + authz.ObjectPlatform
		for _, s := range seen {
			if s == want {
				return
			}
		}
		t.Errorf("platform check %q never observed; seen = %v", want, seen)
	})

	t.Run("developer without the platform operations grant is denied", func(t *testing.T) {
		srv, database := itDecideServer(t, denyAll, decideGrants{"user-3": {authz.PermApprovalsManage}}, nil)
		defer srv.Close()
		id := itSeedRequest(t, database, "org:1", "", types.ApprovalActionTenantDecommission, "user:req-1")
		if code, body := itDecide(t, srv, "acme", id, "acme-only"); code != http.StatusForbidden {
			t.Fatalf("developer decide = %d: %s, want 403", code, body)
		}
	})

	t.Run("outsider with no grant anywhere is denied", func(t *testing.T) {
		srv, database := itDecideServer(t, denyAll, decideGrants{}, nil)
		defer srv.Close()
		id := itSeedRequest(t, database, "org:1", "", types.ApprovalActionTenantDecommission, "user:req-1")
		if code, body := itDecide(t, srv, "acme", id, "outsider"); code != http.StatusForbidden {
			t.Fatalf("outsider decide = %d: %s, want 403", code, body)
		}
	})

	t.Run("requester cannot self-decide even as org_creator", func(t *testing.T) {
		srv, database := itDecideServer(t, platformOnly, decideGrants{}, nil)
		defer srv.Close()
		id := itSeedRequest(t, database, "org:1", "", types.ApprovalActionTenantDecommission, "user:user-2")
		if code, body := itDecide(t, srv, "acme", id, "outsider"); code != http.StatusForbidden {
			t.Fatalf("self-decide = %d: %s, want 403", code, body)
		}
	})

	t.Run("platform-engineer approves via ModelV2 grant after the primary check fails", func(t *testing.T) {
		srv, database := itDecideServer(t, denyAll, decideGrants{"user-3": {authz.PermApprovalsManage, authz.PermClustersRegister}}, nil)
		defer srv.Close()
		id := itSeedRequest(t, database, "org:1", "", types.ApprovalActionTenantDecommission, "user:req-1")
		if code, body := itDecide(t, srv, "acme", id, "acme-only"); code != http.StatusOK {
			t.Fatalf("platform-engineer decide = %d: %s", code, body)
		}
	})

	t.Run("viewer is denied at the handler floor after the sweep", func(t *testing.T) {
		srv, database := itDecideServer(t, denyAll, decideGrants{"user-3": {}}, nil)
		defer srv.Close()
		id := itSeedRequest(t, database, "org:1", "", types.ApprovalActionTenantDecommission, "user:req-1")
		if code, body := itDecide(t, srv, "acme", id, "acme-only"); code != http.StatusForbidden {
			t.Fatalf("viewer decide = %d: %s, want 403", code, body)
		}
	})

	t.Run("second decide on the same approval conflicts", func(t *testing.T) {
		srv, database := itDecideServer(t, denyAll, decideGrants{"user-3": {authz.PermApprovalsManage, authz.PermClustersRegister}}, nil)
		defer srv.Close()
		id := itSeedRequest(t, database, "org:1", "", types.ApprovalActionTenantDecommission, "user:req-1")
		if code, body := itDecide(t, srv, "acme", id, "acme-only"); code != http.StatusOK {
			t.Fatalf("first decide = %d: %s", code, body)
		}
		if code, body := itDecide(t, srv, "acme", id, "acme-only"); code != http.StatusConflict {
			t.Fatalf("second decide = %d: %s, want 409", code, body)
		}
	})

	t.Run("unauthenticated decide is rejected", func(t *testing.T) {
		srv, database := itDecideServer(t, denyAll, decideGrants{"user-3": {authz.PermApprovalsManage, authz.PermClustersRegister}}, nil)
		defer srv.Close()
		id := itSeedRequest(t, database, "org:1", "", types.ApprovalActionTenantDecommission, "user:req-1")
		if code, _ := itDecide(t, srv, "acme", id, ""); code != http.StatusUnauthorized {
			t.Fatalf("no-token decide = %d, want 401", code)
		}
		if code, _ := itDecide(t, srv, "acme", id, "bogus"); code != http.StatusUnauthorized {
			t.Fatalf("bad-token decide = %d, want 401", code)
		}
	})
}

// TestCancelLifecycleFrozenOrg pins the issue #74 abort fallback: when the
// legacy handler's primary organization check fails, the requester can still
// withdraw a pending decommission through org_creator or a ModelV2 grant.
func TestCancelLifecycleFrozenOrg(t *testing.T) {
	denyAll := itAuthorizer{allow: map[string]bool{}}
	platformOnly := itAuthorizer{allow: map[string]bool{authz.ObjectPlatform: true}}

	t.Run("platform-admin requester cancels after the sweep", func(t *testing.T) {
		srv, database := itDecideServer(t, platformOnly, decideGrants{}, nil)
		defer srv.Close()
		// "outsider" (user-2) requested the decommission and holds org_creator.
		id := itSeedRequest(t, database, "org:1", "", types.ApprovalActionTenantDecommission, "user:user-2")
		code, body := itCancel(t, srv, "acme", id, "outsider")
		if code != http.StatusOK {
			t.Fatalf("platform-admin cancel = %d: %s", code, body)
		}
		var out struct {
			Approval types.ApprovalRequest `json:"approval"`
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(err)
		}
		if out.Approval.State != types.ApprovalStateCancelled {
			t.Errorf("state = %q, want cancelled", out.Approval.State)
		}
	})

	t.Run("org-admin requester cancels via ModelV2 grant after the primary check fails", func(t *testing.T) {
		srv, database := itDecideServer(t, denyAll, decideGrants{"user-3": {authz.PermApprovalsManage, authz.PermClustersRegister}}, nil)
		defer srv.Close()
		id := itSeedRequest(t, database, "org:1", "", types.ApprovalActionTenantDecommission, "user:user-3")
		if code, body := itCancel(t, srv, "acme", id, "acme-only"); code != http.StatusOK {
			t.Fatalf("org-admin cancel = %d: %s", code, body)
		}
	})

	t.Run("non-requester org-admin cannot cancel", func(t *testing.T) {
		srv, database := itDecideServer(t, denyAll, decideGrants{"user-3": {authz.PermApprovalsManage, authz.PermClustersRegister}}, nil)
		defer srv.Close()
		id := itSeedRequest(t, database, "org:1", "", types.ApprovalActionTenantDecommission, "user:req-1")
		if code, body := itCancel(t, srv, "acme", id, "acme-only"); code != http.StatusForbidden {
			t.Fatalf("non-requester cancel = %d: %s, want 403", code, body)
		}
	})

	t.Run("outsider with no grant cannot cancel", func(t *testing.T) {
		srv, database := itDecideServer(t, denyAll, decideGrants{}, nil)
		defer srv.Close()
		id := itSeedRequest(t, database, "org:1", "", types.ApprovalActionTenantDecommission, "user:req-1")
		if code, body := itCancel(t, srv, "acme", id, "outsider"); code != http.StatusForbidden {
			t.Fatalf("outsider cancel = %d: %s, want 403", code, body)
		}
	})
}

// TestDecideCatalogPlatformAdminPolicy covers the non-frozen path: an
// org-admin approves a catalog request under the platform-admin policy.
func TestDecideCatalogPlatformAdminPolicy(t *testing.T) {
	az := itAuthorizer{allow: map[string]bool{"organization:1": true}}
	items := decideItems{item: &types.CatalogItem{ID: "core/postgres-aws", ApprovalPolicy: types.ApprovalPolicyPlatformAdmin}}
	srv, database := itDecideServer(t, az, decideGrants{"user-3": {authz.PermApprovalsManage, authz.PermClustersRegister}}, items)
	defer srv.Close()
	if _, err := database.Pool.Exec(context.Background(),
		`INSERT INTO catalog_items (id, source, name) VALUES ('core/postgres-aws', 'curated', 'postgres-aws')`); err != nil {
		t.Fatal(err)
	}
	id := itSeedRequest(t, database, "org:1", "core/postgres-aws", "", "user:req-1")
	code, body := itDecide(t, srv, "acme", id, "acme-only")
	if code != http.StatusOK {
		t.Fatalf("org-admin catalog decide = %d: %s", code, body)
	}
	var out struct {
		Approval types.ApprovalRequest `json:"approval"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	if out.Approval.State != types.ApprovalStateApproved {
		t.Errorf("state = %q, want approved", out.Approval.State)
	}
}
