//go:build integration

package verification_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	trustedsource "github.com/7K-Inari/inari-api/contract/trustedsource/v1"
	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/catalog"
	"github.com/7K-Inari/inari-server/internal/inventory"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/7K-Inari/inari-server/internal/types"
	verification "github.com/7K-Inari/inari-server/internal/verification"
)

func TestPruneHistoryHonorsPolicyAgeHistoryAndPending(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations (id, slug, display_name, keycloak_org_id) VALUES ('org:1','acme','Acme','kc-1');
		INSERT INTO clusters (id, org_id, name, state, labels) VALUES ('cluster:1','org:1','kind','active','{"inari.dev/environment":"staging"}');
		INSERT INTO resource_targets (id, org_id, name, resource_kind, resource_id, capability) VALUES ('rt-1','org:1','kind','cluster','cluster:1','deployment.cluster');
		INSERT INTO resource_instances (id, org_id, cluster_id, catalog_item_id, version, artifact_digest, spec, commit_sha, generation, sync_state, observed_revision, sync_operation_id, sync_operation_phase)
		VALUES ('inst-1','org:1','cluster:1','hiroba/example','1.4.0','`+digestA+`','{"replicas":2}','0123456789abcdef0123456789abcdef01234567',4,'synced','0123456789abcdef0123456789abcdef01234567','op-7','Succeeded')`); err != nil {
		t.Fatal(err)
	}
	instance := syncedInstance()
	instance.OrgID = "org:1"
	instance.ClusterID = "cluster:1"
	if err := database.Pool.QueryRow(ctx, `SELECT uid FROM resource_instances WHERE id='inst-1'`).Scan(&instance.UID); err != nil {
		t.Fatal(err)
	}
	app := &catalog.AdmittedVersion{Version: &types.CatalogItemVersion{
		ItemID: instance.CatalogItemID, Version: instance.Version, ArtifactDigest: instance.ArtifactDigest,
		Payload: json.RawMessage(`{"admission":{"runtime":{"target":"web","suiteDigest":"` + digestC + `","profile":"ci","result":"passed"}}}`),
	}}
	service := verification.NewService(database, verification.NewStore(), &fakeSuiteAdmitter{admitted: admittedSuite(), app: app}, inventory.NewStore(), &fakeTargetResolver{}, audit.NewStore())
	release, err := service.CreateSuiteRelease(ctx, "user:platform", verification.SuiteAdmissionInput{OrgID: instance.OrgID, SourceID: "hiroba", Descriptor: admittedSuite().Descriptor, Environment: trustedsource.EnvironmentStaging, Profile: verification.ProfileStage})
	if err != nil {
		t.Fatal(err)
	}
	environmentInput := validEnvironment(trustedsource.EnvironmentStaging)
	environmentInput.OrgID = instance.OrgID
	environment, err := service.PutEnvironmentPolicy(ctx, "user:platform", environmentInput)
	if err != nil {
		t.Fatal(err)
	}
	grant := validGrant()
	grant.OrgID = instance.OrgID
	grant.EnvironmentPolicyID = environment.ID
	grant.SuiteReleaseID = release.ID
	grant, err = service.PutGrant(ctx, "user:platform", grant)
	if err != nil {
		t.Fatal(err)
	}
	policy := validRunPolicy(t, instance)
	policy.OrgID = instance.OrgID
	policy.Binding.SuiteGrantID = grant.ID
	policy.Retention.ResultDays = 1
	policy.Retention.SuccessfulHistory = 100
	policy.Retention.FailedHistory = 100
	if _, err := service.PutPolicy(ctx, instance.OrgID, "user:team", policy); err != nil {
		t.Fatal(err)
	}

	insertRun := func(id, status string, created time.Time) {
		t.Helper()
		run, err := verification.BuildRun(policy, grant.Revision, instance, policy.Trigger("manual", id), created)
		if err != nil {
			t.Fatal(err)
		}
		run.ID = id
		run.RunKey = id
		run.Status = status
		if _, err := database.Pool.Exec(ctx, `INSERT INTO verification_runs
			(id,run_key,org_id,instance_id,instance_uid,app_revision,app_artifact_digest,suite_digest,profile,trigger,trigger_fingerprint,status,policy_revision,grant_revision,created_at,updated_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$15)`,
			run.ID, run.RunKey, run.OrgID, run.InstanceID, run.InstanceUID, run.AppRevision, run.AppArtifactDigest, run.SuiteDigest,
			run.Profile, run.Trigger, run.TriggerFingerprint, run.Status, run.PolicyRevision, run.GrantRevision, created); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	insertRun("run-old-pass", "passed", now.Add(-72*time.Hour))
	insertRun("run-recent-pass", "passed", now.Add(-time.Hour))
	insertRun("run-old-fail", "failed", now.Add(-48*time.Hour))
	insertRun("run-pending", "verification_pending", now.Add(-96*time.Hour))
	insertRun("run-old-start-recent-completion", "passed", now.Add(-72*time.Hour))
	if _, err := database.Pool.Exec(ctx, `UPDATE verification_runs SET updated_at=$1 WHERE id='run-old-start-recent-completion'`, now); err != nil {
		t.Fatal(err)
	}
	store := verification.NewStore()
	deleted, err := store.PruneHistory(ctx, database.Pool, now, 500)
	if err != nil {
		t.Fatal(err)
	}
	if deleted != 2 {
		t.Fatalf("deleted = %d, want old pass/fail only", deleted)
	}
	var remaining int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM verification_runs WHERE id IN ('run-old-pass','run-old-fail')`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("old terminal rows remaining = %d", remaining)
	}
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM verification_runs WHERE id IN ('run-recent-pass','run-pending','run-old-start-recent-completion')`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 3 {
		t.Fatalf("recent/pending/newly completed rows remaining = %d, want 3", remaining)
	}
}
