//go:build integration

package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

const (
	schemaRoleA  = "00000000-0000-0000-0000-0000000000a1"
	schemaRoleB  = "00000000-0000-0000-0000-0000000000b1"
	schemaTeamA  = "00000000-0000-0000-0000-0000000000a2"
	schemaTeamB  = "00000000-0000-0000-0000-0000000000b2"
	schemaRoleA2 = "00000000-0000-0000-0000-0000000000a3"
)

type schemaFixture struct {
	db           *DB
	instanceAUID string
	instanceBUID string
}

func newSchemaFixture(t *testing.T) *schemaFixture {
	t.Helper()
	dsn := startPostgres(t)
	name := fmt.Sprintf("invariants_%d", time.Now().UnixNano())
	createDatabase(t, dsn("inari"), name)
	database, err := Connect(context.Background(), dsn(name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(database.Close)
	if err := database.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	statements := []string{
		`INSERT INTO organizations (id,slug,display_name,keycloak_org_id) VALUES
			('org:a','a','A','kc-a'),('org:b','b','B','kc-b')`,
		`INSERT INTO users (id) VALUES ('user:a'),('user:b'),('user:c')`,
		`INSERT INTO roles (id,org_id,name,display_name) VALUES
			('` + schemaRoleA + `','org:a','admin','Admin A'),
			('` + schemaRoleA2 + `','org:a','editor','Editor A'),
			('` + schemaRoleB + `','org:b','admin','Admin B')`,
		`INSERT INTO teams (id,org_id,name,role_id,keycloak_group_path) VALUES
			('` + schemaTeamA + `','org:a','team-a','` + schemaRoleA + `','/a/team-a'),
			('` + schemaTeamB + `','org:b','team-b','` + schemaRoleB + `','/b/team-b')`,
		`INSERT INTO tenant_git_repos (id,org_id,name,repo,scope,is_default) VALUES
			('repo-a','org:a','baseline','acme/a','platform',true),
			('repo-b','org:b','baseline','acme/b','platform',true)`,
		`INSERT INTO clusters (id,org_id,name) VALUES
			('cluster-a','org:a','a'),('cluster-a2','org:a','a2'),('cluster-b','org:b','b')`,
		`INSERT INTO resource_instances (id,org_id,cluster_id,catalog_item_id,version,spec,repo_id) VALUES
			('instance-a','org:a','cluster-a','item','1','{}','repo-a'),
			('instance-b','org:b','cluster-b','item','1','{}','repo-b')`,
		`INSERT INTO cloud_accounts (id,org_id,account_id,role_arn) VALUES
			('account-a','org:a','111','arn:a'),('account-b','org:b','222','arn:b')`,
		`INSERT INTO cluster_sets (id,org_id,name) VALUES
			('set-a','org:a','a'),('set-b','org:b','b')`,
		`INSERT INTO resource_targets (id,org_id,name,resource_kind,resource_id,capability) VALUES
			('target-a','org:a','A','cluster','cluster-a','deployment.cluster'),
			('target-b','org:b','B','cluster','cluster-b','deployment.cluster')`,
		`INSERT INTO rollouts (id,org_id,name,kind) VALUES ('rollout-a','org:a','a','agent_upgrade')`,
		`INSERT INTO notification_endpoints (id,org_id,name,kind,url) VALUES
			('endpoint-a','org:a','a','webhook','https://a.invalid')`,
		`INSERT INTO outbox (org_id,event_type,payload) VALUES ('org:b','test.b','{}')`,
	}
	for _, statement := range statements {
		if _, err := database.Pool.Exec(ctx, statement); err != nil {
			t.Fatalf("seed schema fixture: %v\n%s", err, statement)
		}
	}
	fixture := &schemaFixture{db: database}
	if err := database.Pool.QueryRow(ctx, "SELECT uid FROM resource_instances WHERE id='instance-a'").Scan(&fixture.instanceAUID); err != nil {
		t.Fatal(err)
	}
	if err := database.Pool.QueryRow(ctx, "SELECT uid FROM resource_instances WHERE id='instance-b'").Scan(&fixture.instanceBUID); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func requireSQLState(t *testing.T, err error, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("statement succeeded, want SQLSTATE %s", code)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != code {
		t.Fatalf("error = %v, want SQLSTATE %s", err, code)
	}
}

func TestTenantIsolationConstraints(t *testing.T) {
	fixture := newSchemaFixture(t)
	ctx := context.Background()
	tests := []struct {
		name string
		sql  string
	}{
		{"instance cross-tenant cluster", `INSERT INTO resource_instances
			(id,org_id,cluster_id,catalog_item_id,version,spec) VALUES ('bad-instance','org:a','cluster-b','item','1','{}')`},
		{"instance repoint cross-tenant cluster", `UPDATE resource_instances SET cluster_id='cluster-b' WHERE id='instance-a'`},
		{"cluster cross-tenant baseline repo", `UPDATE clusters SET baseline_repo_id='repo-b' WHERE id='cluster-a'`},
		{"membership cross-tenant team", `INSERT INTO memberships (user_id,org_id,team_id,role_id)
			VALUES ('user:a','org:a','` + schemaTeamB + `','` + schemaRoleA + `')`},
		{"membership team role mismatch", `INSERT INTO memberships (user_id,org_id,team_id,role_id)
			VALUES ('user:a','org:a','` + schemaTeamA + `','` + schemaRoleB + `')`},
		{"command credential cluster mismatch", `INSERT INTO agent_commands (id,cluster_id,type,payload)
			VALUES ('command-a','cluster-a','test','{}') ON CONFLICT DO NOTHING;
			INSERT INTO agent_command_credentials (credential_ref,command_id,cluster_id,token_enc,dek_enc,expires_at)
			VALUES ('cred-bad','command-a','cluster-b','\\x01','\\x02',now()+interval '1 hour')`},
		{"resource grant cross-tenant team", `INSERT INTO resource_target_grants (target_id,org_id,team_id,relation)
			VALUES ('target-a','org:a','` + schemaTeamB + `','view')`},
		{"rollout target cross-tenant cluster", `INSERT INTO rollout_targets (rollout_id,org_id,cluster_id,stage)
			VALUES ('rollout-a','org:a','cluster-b',1)`},
		{"channel cross-tenant cluster set", `INSERT INTO agent_channels (id,org_id,cluster_set_id,channel,desired_agent_version)
			VALUES ('channel-bad','org:a','set-b','stable','1.0.0')`},
		{"drift cross-tenant cluster", `INSERT INTO drift_events (id,org_id,cluster_id,kind)
			VALUES ('drift-bad','org:a','cluster-b','agent_version')`},
		{"zone cross-tenant management account", `INSERT INTO tenant_zones
			(id,slug,display_name,owner_org_id,ou_id,region,management_account_id)
			VALUES ('zone-bad','bad','Bad','org:a','ou-a','us-east-1','account-b')`},
		{"deployment plan cross-tenant instance", `INSERT INTO deployment_plans
			(id,org_id,requester,operation,source_kind,app_instance_id,app_version,app_digest,plan_fingerprint,state,plan_document)
			VALUES ('plan-bad','org:a','user:a','deploy','catalog','instance-b','1','sha256:a','fingerprint','pending','{}')`},
		{"verification run cross-tenant instance", `INSERT INTO verification_runs
			(id,run_key,org_id,instance_id,instance_uid,app_revision,app_artifact_digest,suite_digest,profile,trigger,trigger_fingerprint,status,policy_revision,grant_revision)
			VALUES ('run-bad','key-bad','org:a','instance-b','` + fixture.instanceBUID + `','rev','sha256:a','sha256:b','stage','{}','trigger','pending',1,1)`},
		{"notification cross-tenant outbox", `INSERT INTO notification_deliveries (endpoint_id,org_id,event_type,payload,outbox_event_id)
			SELECT 'endpoint-a','org:a','test.b','{}',id FROM outbox WHERE org_id='org:b'`},
		{"audit ingestion cross-tenant event", `INSERT INTO audit_events
			(id,org_id,actor,action,object_type,object_id)
			VALUES ('00000000-0000-0000-0000-0000000000c1','org:b','actor','test','object','object-b');
			INSERT INTO audit_ingestions (client_id,event_id,org_id,request_hash,audit_event_id)
			VALUES ('client-a','event-a','org:a','hash','00000000-0000-0000-0000-0000000000c1')`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := fixture.db.Pool.Exec(ctx, tc.sql)
			requireSQLState(t, err, "23503")
		})
	}

	if _, err := fixture.db.Pool.Exec(ctx, `INSERT INTO audit_events
		(id,org_id,actor,action,object_type,object_id)
		VALUES ('00000000-0000-0000-0000-0000000000c2','org:a','actor','test','object','object-a');
		INSERT INTO audit_ingestions (client_id,event_id,org_id,request_hash,audit_event_id)
		VALUES ('client-a','event-a','org:a','hash','00000000-0000-0000-0000-0000000000c2')`); err != nil {
		t.Fatalf("valid same-org audit ingestion rejected: %v", err)
	}
	if _, err := fixture.db.Pool.Exec(ctx, `INSERT INTO memberships (user_id,org_id,team_id,role_id)
		VALUES ('user:c','org:a','`+schemaTeamA+`','`+schemaRoleA+`')`); err != nil {
		t.Fatalf("valid same-org membership rejected: %v", err)
	}
	if _, err := fixture.db.Pool.Exec(ctx, `INSERT INTO tenant_zones
		(id,slug,display_name,owner_org_id,ou_id,region,management_account_id)
		VALUES ('zone-a','zone-a','Zone A','org:a','ou-a','us-east-1','account-a')`); err != nil {
		t.Fatalf("valid pending zone rejected: %v", err)
	}
	if _, err := fixture.db.Pool.Exec(ctx, `INSERT INTO resource_target_grants (target_id,org_id,team_id,relation)
		VALUES ('target-a','org:a','`+schemaTeamA+`','view')`); err != nil {
		t.Fatalf("valid same-org grant rejected: %v", err)
	}
	// Role changes may converge through a temporary same-org team/role
	// mismatch; cross-tenant team and role references remain rejected above.
	if _, err := fixture.db.Pool.Exec(ctx, `INSERT INTO memberships (user_id,org_id,team_id,role_id)
		VALUES ('user:b','org:a','`+schemaTeamA+`','`+schemaRoleA2+`')`); err != nil {
		t.Fatalf("valid same-org role-convergence membership rejected: %v", err)
	}
}

func TestAddonScopeAndUniqueness(t *testing.T) {
	fixture := newSchemaFixture(t)
	ctx := context.Background()
	if _, err := fixture.db.Pool.Exec(ctx, `INSERT INTO cluster_addons
		(id,org_id,scope,cluster_id,catalog_item,deploy_mode,repo_id,source)
		VALUES ('addon-fleet','org:a','fleet',NULL,'item','applicationset','repo-a','{}')`); err != nil {
		t.Fatalf("valid fleet addon rejected: %v", err)
	}
	_, err := fixture.db.Pool.Exec(ctx, `INSERT INTO cluster_addons
		(id,org_id,scope,cluster_id,catalog_item,deploy_mode,source)
		VALUES ('addon-fleet-duplicate','org:a','fleet',NULL,'item','applicationset','{}')`)
	requireSQLState(t, err, "23505")

	for _, id := range []string{"addon-a", "addon-a2"} {
		clusterID := "cluster-a"
		if id == "addon-a2" {
			clusterID = "cluster-a2"
		}
		if _, err := fixture.db.Pool.Exec(ctx, `INSERT INTO cluster_addons
			(id,org_id,scope,cluster_id,catalog_item,deploy_mode,repo_id,source)
			VALUES ($1,'org:a','cluster',$2,'item','application','repo-a','{}')`, id, clusterID); err != nil {
			t.Fatalf("valid cluster addon %s rejected: %v", id, err)
		}
	}
	_, err = fixture.db.Pool.Exec(ctx, `INSERT INTO cluster_addons
		(id,org_id,scope,cluster_id,catalog_item,deploy_mode,source)
		VALUES ('addon-a-duplicate','org:a','cluster','cluster-a','item','application','{}')`)
	requireSQLState(t, err, "23505")
	_, err = fixture.db.Pool.Exec(ctx, `INSERT INTO cluster_addons
		(id,org_id,scope,cluster_id,catalog_item,deploy_mode,source)
		VALUES ('addon-cross','org:a','cluster','cluster-b','other','application','{}')`)
	requireSQLState(t, err, "23503")
	_, err = fixture.db.Pool.Exec(ctx, `INSERT INTO cluster_addons
		(id,org_id,scope,cluster_id,catalog_item,deploy_mode,source)
		VALUES ('addon-bad-fleet','org:a','fleet','cluster-a','bad','applicationset','{}')`)
	requireSQLState(t, err, "23514")
	_, err = fixture.db.Pool.Exec(ctx, `INSERT INTO cluster_addons
		(id,org_id,scope,cluster_id,catalog_item,deploy_mode,source)
		VALUES ('addon-bad-cluster','org:a','cluster',NULL,'bad','application','{}')`)
	requireSQLState(t, err, "23514")
}

func TestAuditAccessIndexAndNoRLS(t *testing.T) {
	fixture := newSchemaFixture(t)
	ctx := context.Background()
	if _, err := fixture.db.Pool.Exec(ctx, "SET enable_seqscan=off"); err != nil {
		t.Fatal(err)
	}
	rows, err := fixture.db.Pool.Query(ctx, `EXPLAIN (COSTS OFF)
		SELECT id FROM audit_events WHERE org_id='org:a'
		ORDER BY created_at DESC, id LIMIT 100`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(line + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan.String(), "audit_events_org_created_id_idx") {
		t.Fatalf("audit keyset query does not use v1 index:\n%s", plan.String())
	}
	var rls int
	if err := fixture.db.Pool.QueryRow(ctx, `SELECT count(*) FROM pg_class c
		JOIN pg_namespace n ON n.oid=c.relnamespace
		WHERE n.nspname='public' AND c.relkind='r' AND c.relrowsecurity`).Scan(&rls); err != nil {
		t.Fatal(err)
	}
	if rls != 0 {
		t.Fatalf("RLS enabled on %d v1 tables, want no default RLS", rls)
	}
}

func TestAuditRetentionIndexesAtRepresentativeVolume(t *testing.T) {
	fixture := newSchemaFixture(t)
	ctx := context.Background()
	if _, err := fixture.db.Pool.Exec(ctx, `INSERT INTO audit_events
		(id,org_id,actor,action,object_type,object_id,created_at)
		SELECT gen_random_uuid(),'org:'||(g%20),'system','retention.seed','test',g::text,
			now()-g*interval '1 minute' FROM generate_series(1,5000) g;
		INSERT INTO audit_archive
		(id,org_id,actor,action,object_type,object_id,created_at,archived_at)
		SELECT gen_random_uuid(),'org:'||(g%20),'system','retention.seed','test',g::text,
			now()-g*interval '1 minute',now()-g*interval '1 minute' FROM generate_series(1,5000) g;
		ANALYZE audit_events; ANALYZE audit_archive; SET enable_seqscan=off`); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		query string
		index string
	}{
		{name: "hot", index: "audit_events_retention_idx", query: `EXPLAIN (COSTS OFF)
			SELECT id,org_id,actor,impersonator,action,object_type,object_id,payload,created_at
			FROM audit_events WHERE created_at < now()-interval '24 hours' ORDER BY created_at,id LIMIT 100`},
		{name: "archive", index: "audit_archive_retention_idx", query: `EXPLAIN (COSTS OFF)
			SELECT archived_at,id FROM audit_archive WHERE archived_at < now()-interval '24 hours'
			ORDER BY archived_at,id LIMIT 100`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := fixture.db.Pool.Query(ctx, tc.query)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			var plan strings.Builder
			for rows.Next() {
				var line string
				if err := rows.Scan(&line); err != nil {
					t.Fatal(err)
				}
				plan.WriteString(line + "\n")
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(plan.String(), tc.index) {
				t.Fatalf("retention query does not use %s:\n%s", tc.index, plan.String())
			}
		})
	}
}

func TestOutboxDeliveryClaimSchema(t *testing.T) {
	fixture := newSchemaFixture(t)
	ctx := context.Background()
	var bridgeColumns int
	if err := fixture.db.Pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns
		WHERE table_schema='public' AND table_name='outbox'
		  AND column_name IN ('published_at','attempts','last_error')`).Scan(&bridgeColumns); err != nil {
		t.Fatal(err)
	}
	if bridgeColumns != 0 {
		t.Fatalf("temporary outbox bridge columns remain: %d", bridgeColumns)
	}
	var eventID int64
	if err := fixture.db.Pool.QueryRow(ctx, `INSERT INTO outbox (org_id,event_type,payload)
		VALUES ('org:a','test.delivery','{}') RETURNING id`).Scan(&eventID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.db.Pool.Exec(ctx, `INSERT INTO outbox_deliveries (outbox_event_id,handler_name)
		VALUES ($1,'tuple-writer')`, eventID); err != nil {
		t.Fatalf("pending delivery rejected: %v", err)
	}
	if _, err := fixture.db.Pool.Exec(ctx, `UPDATE outbox_deliveries SET status='claimed',
		claim_token=gen_random_uuid(),leased_by='worker-a',leased_at=now(),lease_expires_at=now()+interval '1 minute'
		WHERE outbox_event_id=$1 AND handler_name='tuple-writer'`, eventID); err != nil {
		t.Fatalf("claimed delivery rejected: %v", err)
	}
	if _, err := fixture.db.Pool.Exec(ctx, `UPDATE outbox_deliveries SET status='delivered',completed_at=now(),
		claim_token=NULL,leased_by=NULL,leased_at=NULL,lease_expires_at=NULL
		WHERE outbox_event_id=$1 AND handler_name='tuple-writer'`, eventID); err != nil {
		t.Fatalf("terminal delivery rejected: %v", err)
	}
}
