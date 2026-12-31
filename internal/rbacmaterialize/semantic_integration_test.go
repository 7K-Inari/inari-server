//go:build integration

package rbacmaterialize

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/clusterregistry"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/orchestrator/gitprovider"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/7K-Inari/inari-server/internal/types"
)

func TestSemanticHandlerRendersAndRetractsRealConfirmedGrants(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES ('org:1','acme','Acme','kc-1')`); err != nil {
		t.Fatal(err)
	}
	var roleID string
	if err := database.Pool.QueryRow(ctx, `INSERT INTO roles(org_id,name,display_name) VALUES ('org:1','legacy','Legacy') RETURNING id`).Scan(&roleID); err != nil {
		t.Fatal(err)
	}
	var teamID string
	if err := database.Pool.QueryRow(ctx, `INSERT INTO teams(org_id,name,role_id,keycloak_group_path) VALUES ('org:1','admins',$1,'tenant-acme/admins') RETURNING id`, roleID).Scan(&teamID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO clusters(id,org_id,name) VALUES ('cluster-1','org:1','one')`); err != nil {
		t.Fatal(err)
	}
	application, err := iam.NewClusterAccessApplication(database, nil)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := iam.NewStore(database).CreateClusterAccessGrant(ctx, "org:1", "cluster-1", "admins", iam.ClusterAccessAdmin, "creator")
	if err != nil {
		t.Fatal(err)
	}
	grant, err = application.ConfirmClusterAccessGrant(ctx, "org:1", grant.ID, 1, "reviewer")
	if err != nil {
		t.Fatal(err)
	}
	tenancyService := tenancy.NewService(database, nil, tenancy.NewStore(), audit.NewStore())
	clusters := clusterregistry.NewService(database, nil, clusterregistry.NewStore(), audit.NewStore(), time.Hour, false)
	git := gitprovider.NewFake()
	handler, err := NewSemanticHandler(tenancyService, clusters, application, git, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]string{"orgId": "org:1", "clusterId": "cluster-1"})
	if err != nil {
		t.Fatal(err)
	}
	ev := &types.OutboxEvent{EventType: iam.EventClusterAccessGrantsChanged, Payload: payload}
	if err := handler.Handle(ctx, ev); err != nil {
		t.Fatal(err)
	}
	files := git.Files("acme-inari-state", "main")
	bindings := files[ClusterRoleBindingsPath]
	if !strings.Contains(bindings, "tenant-acme-admins-admin") || !strings.Contains(bindings, "/tenant-acme/admins") {
		t.Errorf("real confirmed grant binding missing:\n%s", bindings)
	}
	if _, err := application.DeactivateClusterAccessGrant(ctx, "org:1", grant.ID, 2, "reviewer"); err != nil {
		t.Fatal(err)
	}
	if err := handler.Handle(ctx, ev); err != nil {
		t.Fatal(err)
	}
	if bindings := git.Files("acme-inari-state", "main")[ClusterRoleBindingsPath]; strings.TrimSpace(bindings) != "" {
		t.Errorf("deactivated grant was not retracted:\n%s", bindings)
	}
}
