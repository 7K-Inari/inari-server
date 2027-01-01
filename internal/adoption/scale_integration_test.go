//go:build integration && adoption_scale

package adoption

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// TestMillionFactIncrementalRefreshScale is an explicit offline benchmark:
//
//	go test -tags='integration adoption_scale' ./internal/adoption -run TestMillionFactIncrementalRefreshScale
//
// Canonical rows are seeded in bulk as the post-backfill fixture. Each actor
// has 100 events across ten repeated five-minute cells (ten facts per cell),
// giving one million facts but 100,000 distinct canonical bucket rows.
// The timed operation is the normal read-model refresh, not source INSERT throughput.
func TestMillionFactIncrementalRefreshScale(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	asOf := time.Date(2026, time.January, 31, 0, 0, 0, 0, time.UTC)
	seedStarted := time.Now()
	t.Log("seeding one-million-fact canonical backfill fixture")
	if _, err := store.database.Pool.Exec(ctx, `INSERT INTO organizations (id,slug,display_name,keycloak_org_id)
		SELECT 'org:scale-'||lpad(g::text,3,'0'),'scale-'||g,'Scale '||g,'kc-scale-'||g FROM generate_series(1,100) g`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.database.Pool.Exec(ctx, `WITH input AS (
		SELECT g,'scale:'||g AS fact_key,'org:scale-'||lpad((g%100)::text,3,'0') AS org_id,
			'actor-'||(g%10000) AS actor,
			$1::timestamptz-((g/100000)*864+1)*interval '5 minutes' AS bucket_start
		FROM generate_series(1,1000000) g
	), inserted AS (
		INSERT INTO adoption_activity_facts
			(fact_key,org_id,actor_subject,kind,occurred_at,source,source_reference,attribution_source,rule_version)
		SELECT fact_key,org_id,actor,'user_activity',bucket_start+interval '1 second','server_activity',fact_key,
			'authenticated_resource_ownership',$2 FROM input RETURNING fact_key
	), grouped AS (
		SELECT bucket_start,org_id,actor AS actor_subject,count(*) AS fact_count FROM input GROUP BY bucket_start,org_id,actor
	)
	INSERT INTO adoption_activity_buckets
		(bucket_key,bucket_start,org_id,kind,actor_subject,feature,cluster_id,fact_count,last_generation)
	SELECT md5('scale-bucket:'||bucket_start::text||':'||org_id||':'||actor_subject),bucket_start,org_id,'user_activity',actor_subject,'','',fact_count,1000000
	FROM grouped`, asOf, RuleVersion); err != nil {
		t.Fatal(err)
	}
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_refresh_state SET fact_generation=1000000,coverage_start=$1 WHERE id=1`, asOf.Add(-31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	t.Logf("one-million-fact fixture seeded in %s", time.Since(seedStarted))
	for i := 0; i < 200; i++ {
		if _, err := store.RecordFact(ctx, Fact{Key: fmt.Sprintf("scale-managed-%d", i), OrgID: fmt.Sprintf("org:scale-%03d", i%100),
			Kind: FactManagedOperation, ClusterID: fmt.Sprintf("scale-cluster-%d", i), OccurredAt: asOf.Add(-time.Hour),
			Source: "outbox", SourceReference: fmt.Sprintf("scale-managed-%d", i), AttributionSource: "outbox_workflow_ownership", RuleVersion: RuleVersion}); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	t.Log("starting initial read-model publication")
	if err := store.Refresh(ctx, asOf); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Minute {
		t.Fatalf("initial publication of backfilled rows took %s, exceeding five minutes", elapsed)
	} else {
		t.Logf("initial publication of one million backfilled facts: %s", elapsed)
	}
	for i := 0; i < 1000; i++ {
		if _, err := store.RecordFact(ctx, Fact{Key: fmt.Sprintf("scale-next-%d", i), OrgID: fmt.Sprintf("org:scale-%03d", i%100),
			ActorSubject: fmt.Sprintf("actor-%d", i%10000), Kind: FactUserActivity, OccurredAt: asOf.Add(time.Minute),
			Source: "server_activity", SourceReference: fmt.Sprintf("scale-next-%d", i), AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion}); err != nil {
			t.Fatal(err)
		}
	}
	start = time.Now()
	if err := store.Refresh(ctx, asOf.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Minute {
		t.Fatalf("incremental refresh took %s, exceeding five minutes", elapsed)
	} else {
		t.Logf("incremental refresh after one-million-fact backfill: %s", elapsed)
	}
	snapshot, err := store.Snapshot(ctx, ScopeInstance, "", Window24h, asOf.Add(5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.ActiveUsers == 0 || snapshot.ActivelyManagedClusters != 200 {
		t.Fatalf("scale snapshot = %+v, want users and 200 managed clusters", snapshot)
	}
}
