//go:build integration

package adoption

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/db"
)

var scaleProjectionTableCatalog = []struct {
	name  string
	order string
}{
	{name: "adoption_event_receipts", order: "org_id,actor_subject,event_id"},
	{name: "adoption_activity_facts", order: "fact_key"},
	{name: "adoption_activity_buckets", order: "bucket_key"},
	{name: "adoption_window_members", order: "scope,org_id,window_key,subject_type,subject_key,feature"},
	{name: "adoption_window_bucket_presence", order: "window_key,bucket_key"},
	{name: "adoption_window_state", order: "window_key"},
	{name: "adoption_repair_windows", order: "scope,org_id,window_key,bucket_start,rule_version"},
	{name: "adoption_coverage_gaps", order: "gap_key"},
	{name: "adoption_rolling_aggregates", order: "scope,org_id,window_key,as_of,rule_version"},
	{name: "adoption_feature_rolling", order: "scope,org_id,window_key,feature,as_of,rule_version"},
	{name: "adoption_org_daily", order: "org_id,day,rule_version"},
	{name: "adoption_feature_daily", order: "scope,org_id,feature,day,rule_version"},
	{name: "adoption_ingest_cursors", order: "source_name"},
	{name: "adoption_refresh_state", order: "id"},
}

// scaleProjectionFingerprint captures row counts and deterministic ordered
// content hashes for every mutable adoption projection/cursor/gap/repair/state
// table. Actor values participate only in one-way hashes, never in evidence.
func scaleProjectionFingerprint(ctx context.Context, database *db.DB) (string, error) {
	var fingerprint strings.Builder
	for _, table := range scaleProjectionTableCatalog {
		query := fmt.Sprintf(`SELECT count(*),COALESCE(md5(string_agg(md5(row_to_json(t)::text), '' ORDER BY %s)),md5('')) FROM %s t`, table.order, table.name)
		var rows int64
		var contentHash string
		if err := database.Pool.QueryRow(ctx, query).Scan(&rows, &contentHash); err != nil {
			return "", fmt.Errorf("fingerprint %s: %w", table.name, err)
		}
		fmt.Fprintf(&fingerprint, "%s rows=%d contentMd5=%s\n", table.name, rows, contentHash)
	}
	return fingerprint.String(), nil
}

func TestProjectionFingerprintDetectsContentRewriteAtSameRowCount(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	asOf := time.Date(2027, time.January, 15, 12, 0, 0, 0, time.UTC)
	inserted, err := store.RecordFact(ctx, Fact{Key: "fingerprint-fact", OrgID: "org:a", ActorSubject: "before", Kind: FactUserActivity,
		OccurredAt: asOf.Add(-time.Minute), Source: "server_activity", SourceReference: "listCatalog:fingerprint",
		AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion})
	if err != nil || !inserted {
		t.Fatalf("insert fact inserted=%t err=%v", inserted, err)
	}
	before, err := scaleProjectionFingerprint(ctx, store.database)
	if err != nil {
		t.Fatal(err)
	}
	if len(scaleProjectionTableCatalog) != 14 {
		t.Fatalf("mutable table catalog has %d entries, want 14", len(scaleProjectionTableCatalog))
	}
	for _, table := range scaleProjectionTableCatalog {
		if !strings.Contains(before, table.name+" rows=") {
			t.Errorf("fingerprint omits %s", table.name)
		}
	}
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_activity_facts SET actor_subject='after' WHERE fact_key='fingerprint-fact'`); err != nil {
		t.Fatal(err)
	}
	after, err := scaleProjectionFingerprint(ctx, store.database)
	if err != nil {
		t.Fatal(err)
	}
	if before == after {
		t.Fatal("same-count fact content rewrite did not change the fingerprint")
	}
	if !strings.Contains(after, "adoption_activity_facts rows=1") {
		t.Fatalf("content rewrite unexpectedly changed row count: %s", after)
	}
}

func TestProjectionFingerprintDetectsRefreshMetadataRewrite(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	before, err := scaleProjectionFingerprint(ctx, store.database)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.database.Pool.Exec(ctx, `UPDATE adoption_refresh_state SET last_error_code='rewritten' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	after, err := scaleProjectionFingerprint(ctx, store.database)
	if err != nil {
		t.Fatal(err)
	}
	if before == after {
		t.Fatal("refresh metadata rewrite did not change the fingerprint")
	}
}
