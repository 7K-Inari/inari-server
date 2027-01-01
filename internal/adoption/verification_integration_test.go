//go:build integration

package adoption

import (
	"context"
	"testing"
	"time"
)

func TestVerifyDetectsFactAndAggregateDriftWithoutWrites(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	asOf := time.Date(2026, time.January, 15, 12, 5, 0, 0, time.UTC)
	if _, err := store.database.Pool.Exec(ctx, `INSERT INTO audit_events
		(id,org_id,actor,actor_class,action,object_type,object_id,created_at) VALUES
		('40000000-0000-0000-0000-000000000001','org:a','user:alice','human','deploy.requested','resource_instance','instance-a',$1)`, asOf.Add(-3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	request := BackfillRequest{From: asOf.Add(-24 * time.Hour), To: asOf, Batch: 10, MaxBatches: 20}
	if _, err := store.Backfill(ctx, request); err != nil {
		t.Fatal(err)
	}
	if err := store.Refresh(ctx, asOf); err != nil {
		t.Fatal(err)
	}
	states := []FeatureState{{OrgID: "org:a", Feature: FeatureDeployments, Enabled: true, Configured: true}}
	if err := store.PublishFeatureStates(ctx, asOf, states); err != nil {
		t.Fatal(err)
	}
	if err := store.PublishDaily(ctx, asOf, states); err != nil {
		t.Fatal(err)
	}
	verify := request
	verify.Verify = true
	assertMismatch := func(wantZero bool, label string) {
		t.Helper()
		var factsBefore, bucketsBefore, cursorsBefore int
		if err := store.database.Pool.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM adoption_activity_facts),(SELECT count(*) FROM adoption_activity_buckets),
			(SELECT count(*) FROM adoption_ingest_cursors)`).Scan(&factsBefore, &bucketsBefore, &cursorsBefore); err != nil {
			t.Fatal(err)
		}
		result, err := store.Backfill(ctx, verify)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if wantZero && result.Mismatches != 0 || !wantZero && result.Mismatches == 0 {
			t.Fatalf("%s: mismatches=%d, wantZero=%t", label, result.Mismatches, wantZero)
		}
		var factsAfter, bucketsAfter, cursorsAfter int
		if err := store.database.Pool.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM adoption_activity_facts),(SELECT count(*) FROM adoption_activity_buckets),
			(SELECT count(*) FROM adoption_ingest_cursors)`).Scan(&factsAfter, &bucketsAfter, &cursorsAfter); err != nil {
			t.Fatal(err)
		}
		if factsBefore != factsAfter || bucketsBefore != bucketsAfter || cursorsBefore != cursorsAfter {
			t.Fatalf("%s: verification mutated projection or cursors", label)
		}
	}
	assertMismatch(true, "clean projection")
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_rolling_aggregates SET complete=FALSE
		WHERE scope='organization' AND org_id='org:a' AND window_key='24h' AND as_of=$1`, asOf); err != nil {
		t.Fatal(err)
	}
	assertMismatch(false, "aggregate provenance drift")
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_rolling_aggregates SET complete=TRUE
		WHERE scope='organization' AND org_id='org:a' AND window_key='24h' AND as_of=$1`, asOf); err != nil {
		t.Fatal(err)
	}
	if _, err := store.database.Pool.Exec(ctx, `DELETE FROM adoption_rolling_aggregates
		WHERE scope='organization' AND org_id='org:b' AND window_key='24h' AND as_of=$1`, asOf); err != nil {
		t.Fatal(err)
	}
	assertMismatch(false, "missing aggregate row")
	if err := store.Refresh(ctx, asOf); err != nil {
		t.Fatal(err)
	}
	if _, err := store.database.Pool.Exec(ctx, `DELETE FROM adoption_feature_rolling
		WHERE scope='instance' AND window_key='24h' AND feature='deployments' AND as_of=$1`, asOf); err != nil {
		t.Fatal(err)
	}
	assertMismatch(false, "missing instance feature row")
	if err := store.PublishFeatureStates(ctx, asOf, states); err != nil {
		t.Fatal(err)
	}
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_activity_facts SET actor_subject='mallory'
		WHERE fact_key='audit:40000000-0000-0000-0000-000000000001:user'`); err != nil {
		t.Fatal(err)
	}
	assertMismatch(false, "altered canonical fact")
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_activity_facts SET actor_subject='alice'
		WHERE fact_key='audit:40000000-0000-0000-0000-000000000001:user'`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.database.Pool.Exec(ctx, `INSERT INTO adoption_activity_facts
		(fact_key,org_id,actor_subject,kind,occurred_at,source,source_reference,attribution_source,rule_version) VALUES
		('audit:unexpected:user','org:a','unexpected','user_activity',$1,'audit_hot','unexpected','audit_event_time_ownership',$2)`, asOf.Add(-2*time.Hour), RuleVersion); err != nil {
		t.Fatal(err)
	}
	assertMismatch(false, "extra canonical fact")
	if _, err := store.database.Pool.Exec(ctx, `DELETE FROM adoption_activity_facts WHERE fact_key='audit:unexpected:user'`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_rolling_aggregates SET active_users=active_users+1
		WHERE scope='organization' AND org_id='org:a' AND window_key='24h' AND as_of=$1`, asOf); err != nil {
		t.Fatal(err)
	}
	assertMismatch(false, "rolling aggregate drift")
	if err := store.Refresh(ctx, asOf); err != nil {
		t.Fatal(err)
	}
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_org_daily SET active_users=active_users+1
		WHERE org_id='org:a' AND day=$1::date`, asOf); err != nil {
		t.Fatal(err)
	}
	assertMismatch(false, "daily aggregate drift")
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_feature_daily SET using_organizations=using_organizations+1
		WHERE scope='organization' AND org_id='org:a' AND feature='deployments' AND day=$1::date`, asOf); err != nil {
		t.Fatal(err)
	}
	assertMismatch(false, "feature daily aggregate drift")
}
