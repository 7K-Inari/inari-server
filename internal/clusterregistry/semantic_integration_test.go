//go:build integration

package clusterregistry

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/types"
)

func TestClusterRegistrationComposesIAMProposalsAtomically(t *testing.T) {
	server, svc, database := itServerDB(t, nil)
	server.Close()
	ctx := context.Background()
	var legacyRoleID string
	if err := database.Pool.QueryRow(ctx, `INSERT INTO roles(org_id,name,display_name) VALUES ('org:1','legacy','Legacy') RETURNING id`).Scan(&legacyRoleID); err != nil {
		t.Fatal(err)
	}
	for _, team := range []string{"org-admins", "platform-team", "developers", "viewers"} {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO teams(org_id,name,role_id,keycloak_group_path) VALUES ('org:1',$1,$2,$3)`, team, legacyRoleID, "tenant-acme/"+team); err != nil {
			t.Fatal(err)
		}
	}
	application, err := iam.NewClusterAccessApplication(database, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc.grantProposals = application
	if _, err := database.Pool.Exec(ctx, `UPDATE teams SET deleted_at=now() WHERE org_id='org:1' AND name='viewers'`); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateCluster(ctx, "user-1", "org:1", "atomic", nil); !errors.Is(err, iam.ErrInactiveSubject) {
		t.Fatalf("CreateCluster with retired default team = %v, want inactive subject", err)
	}
	var clusters, grants, audits, outbox int
	if err := database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM clusters WHERE org_id='org:1'),
		(SELECT count(*) FROM cluster_access_grants WHERE org_id='org:1'),
		(SELECT count(*) FROM audit_events WHERE org_id='org:1'),
		(SELECT count(*) FROM outbox WHERE org_id='org:1')`).Scan(&clusters, &grants, &audits, &outbox); err != nil {
		t.Fatal(err)
	}
	if clusters != 0 || grants != 0 || audits != 0 || outbox != 0 {
		t.Fatalf("failed registration left clusters/grants/audits/outbox = %d/%d/%d/%d", clusters, grants, audits, outbox)
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE teams SET deleted_at=NULL WHERE org_id='org:1' AND name='viewers'`); err != nil {
		t.Fatal(err)
	}
	cluster, err := svc.CreateCluster(ctx, "user-1", "org:1", "atomic", nil)
	if err != nil {
		t.Fatalf("clean registration retry: %v", err)
	}
	if err := database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM clusters WHERE org_id='org:1'),
		(SELECT count(*) FROM cluster_access_grants WHERE org_id='org:1' AND state='proposed'),
		(SELECT count(*) FROM audit_events WHERE org_id='org:1'),
		(SELECT count(*) FROM outbox WHERE org_id='org:1')`).Scan(&clusters, &grants, &audits, &outbox); err != nil {
		t.Fatal(err)
	}
	if clusters != 1 || grants != 4 || audits != 5 || outbox != 5 {
		t.Errorf("committed clusters/grants/audits/outbox = %d/%d/%d/%d, want 1/4/5/5", clusters, grants, audits, outbox)
	}
	listed, err := application.ListClusterAccessGrants(ctx, "org:1", cluster.ID)
	if err != nil || len(listed) != 4 {
		t.Errorf("grant list = %+v, %v", listed, err)
	}
	for _, grant := range listed {
		if grant.State != iam.GrantProposed || grant.ConfirmedAt != nil || grant.ClusterID != cluster.ID {
			t.Errorf("registration activated grant: %+v", grant)
		}
	}
}

func TestSemanticClusterHTTPGrantLifecycleAndCandidatePages(t *testing.T) {
	legacyServer, svc, database := itServerDB(t, nil)
	legacyServer.Close()
	ctx := context.Background()
	var legacyRoleID string
	if err := database.Pool.QueryRow(ctx, `INSERT INTO roles(org_id,name,display_name) VALUES ('org:1','legacy','Legacy') RETURNING id`).Scan(&legacyRoleID); err != nil {
		t.Fatal(err)
	}
	for _, team := range []string{"org-admins", "platform-team", "developers", "viewers"} {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO teams(org_id,name,role_id,keycloak_group_path) VALUES ('org:1',$1,$2,$3)`, team, legacyRoleID, "tenant-acme/"+team); err != nil {
			t.Fatal(err)
		}
	}
	application, err := iam.NewClusterAccessApplication(database, nil)
	if err != nil {
		t.Fatal(err)
	}
	az := &clusterSemanticRecorder{allowed: true}
	handler, err := NewSemanticHandler(svc, itTenants{"acme": {ID: "org:1", Slug: "acme"}, "acme2": {ID: "org:2", Slug: "acme2"}}, az, application)
	if err != nil {
		t.Fatal(err)
	}
	router, api := httpserver.NewRouter(slog.Default(), itValidator{}, database)
	handler.RegisterRoutes(api)
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	for _, path := range []string{
		"/api/v1/tenants/{org}/clusters/{id}/access-grants",
		"/api/v1/tenants/{org}/clusters/{id}/access-grants/{grantId}",
		"/api/v1/tenants/{org}/clusters/{id}/access-grants/{grantId}/confirm",
	} {
		if api.OpenAPI().Paths[path] == nil {
			t.Errorf("semantic grant route %s is not registered", path)
		}
	}

	code, body := itReq(t, server, http.MethodPost, "/api/v1/tenants/acme/clusters", "good", `{"name":"semantic-a"}`)
	if code != http.StatusOK {
		t.Fatalf("semantic create = %d %s", code, body)
	}
	var created struct {
		Cluster types.Cluster `json:"cluster"`
	}
	if err := json.Unmarshal([]byte(body), &created); err != nil {
		t.Fatal(err)
	}
	firstID := created.Cluster.ID
	code, body = itReq(t, server, http.MethodGet, "/api/v1/tenants/acme/clusters/"+firstID+"/access-grants", "good", "")
	if code != http.StatusOK {
		t.Fatalf("list grants = %d %s", code, body)
	}
	var listed struct {
		Grants []iam.ClusterAccessGrant `json:"grants"`
	}
	if err := json.Unmarshal([]byte(body), &listed); err != nil || len(listed.Grants) != 4 {
		t.Fatalf("grant list = %s, %v", body, err)
	}

	grant := listed.Grants[0]
	code, body = itReq(t, server, http.MethodPost, "/api/v1/tenants/acme/clusters/"+firstID+"/access-grants/"+grant.ID+"/confirm", "good", `{"revision":1}`)
	if code != http.StatusOK {
		t.Fatalf("confirm grant = %d %s", code, body)
	}
	var confirmed struct {
		Grant iam.ClusterAccessGrant `json:"grant"`
	}
	if err := json.Unmarshal([]byte(body), &confirmed); err != nil || confirmed.Grant.State != iam.GrantConfirmed || confirmed.Grant.Revision != 2 {
		t.Errorf("confirmed response = %s, %v", body, err)
	}
	code, body = itReq(t, server, http.MethodDelete, "/api/v1/tenants/acme/clusters/"+firstID+"/access-grants/"+grant.ID, "good", `{"revision":2}`)
	if code != http.StatusOK {
		t.Fatalf("deactivate grant = %d %s", code, body)
	}
	if err := json.Unmarshal([]byte(body), &confirmed); err != nil || confirmed.Grant.State != iam.GrantDeactivated || confirmed.Grant.Revision != 3 {
		t.Errorf("deactivated response = %s, %v", body, err)
	}

	adjust := listed.Grants[1]
	code, body = itReq(t, server, http.MethodPatch, "/api/v1/tenants/acme/clusters/"+firstID+"/access-grants/"+adjust.ID, "good", `{"profile":"viewer","revision":1}`)
	if code != http.StatusOK {
		t.Fatalf("adjust grant = %d %s", code, body)
	}
	if err := json.Unmarshal([]byte(body), &confirmed); err != nil || confirmed.Grant.Profile != iam.ClusterAccessViewer || confirmed.Grant.Revision != 2 {
		t.Errorf("adjusted response = %s, %v", body, err)
	}

	code, body = itReq(t, server, http.MethodPost, "/api/v1/tenants/acme/clusters", "good", `{"name":"semantic-b"}`)
	if code != http.StatusOK {
		t.Fatalf("second semantic create = %d %s", code, body)
	}
	if err := json.Unmarshal([]byte(body), &created); err != nil {
		t.Fatal(err)
	}
	secondID := created.Cluster.ID
	cross := listed.Grants[2]
	code, body = itReq(t, server, http.MethodPost, "/api/v1/tenants/acme/clusters/"+secondID+"/access-grants/"+cross.ID+"/confirm", "good", `{"revision":1}`)
	if code != http.StatusNotFound {
		t.Errorf("same-org cross-cluster confirmation = %d %s, want 404", code, body)
	}
	persisted, err := application.ListClusterAccessGrants(ctx, "org:1", firstID)
	if err != nil {
		t.Fatal(err)
	}
	for _, current := range persisted {
		if current.ID == cross.ID && (current.State != iam.GrantProposed || current.Revision != 1) {
			t.Errorf("cross-cluster grant mutated: %+v", current)
		}
	}

	var beforeClusters, beforeAudits, beforeOutbox int
	if err := database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM clusters WHERE org_id='org:1'),
		(SELECT count(*) FROM audit_events WHERE org_id='org:1'),
		(SELECT count(*) FROM outbox WHERE org_id='org:1')`).Scan(&beforeClusters, &beforeAudits, &beforeOutbox); err != nil {
		t.Fatal(err)
	}
	az.allowed = false
	code, body = itReq(t, server, http.MethodPost, "/api/v1/tenants/acme/clusters", "good", `{"name":"denied"}`)
	if code != http.StatusForbidden {
		t.Errorf("denied semantic create = %d %s, want 403", code, body)
	}
	var afterClusters, afterAudits, afterOutbox int
	if err := database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM clusters WHERE org_id='org:1'),
		(SELECT count(*) FROM audit_events WHERE org_id='org:1'),
		(SELECT count(*) FROM outbox WHERE org_id='org:1')`).Scan(&afterClusters, &afterAudits, &afterOutbox); err != nil {
		t.Fatal(err)
	}
	if beforeClusters != afterClusters || beforeAudits != afterAudits || beforeOutbox != afterOutbox {
		t.Errorf("denied create changed counts: before %d/%d/%d after %d/%d/%d", beforeClusters, beforeAudits, beforeOutbox, afterClusters, afterAudits, afterOutbox)
	}
	az.allowed = true
	firstPage, err := handler.svc.ListClusterPage(ctx, "org:1", "user-1", nil, 1)
	if err != nil || len(firstPage.Clusters) != 1 || firstPage.NextCursor == nil {
		t.Fatalf("first cluster page = %+v, %v", firstPage, err)
	}
	secondPage, err := handler.svc.ListClusterPage(ctx, "org:1", "user-1", firstPage.NextCursor, 1)
	if err != nil || len(secondPage.Clusters) != 1 || secondPage.NextCursor != nil {
		t.Fatalf("second cluster page = %+v, %v", secondPage, err)
	}
	if firstPage.Clusters[0].ID == secondPage.Clusters[0].ID {
		t.Error("candidate cursor repeated a cluster")
	}
	if len(az.batches) != 2 {
		t.Errorf("BatchCheck calls = %d, want one per candidate page", len(az.batches))
	}
}
