//go:build integration

package adoption

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestRetentionBoundariesPreserveRiceAndDailyHistory(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	now := time.Date(2026, time.January, 15, 12, 5, 0, 0, time.UTC)
	cutoff := now.Add(-35 * 24 * time.Hour)
	for _, fact := range []Fact{
		{Key: "old", OrgID: "org:a", ActorSubject: "old", Kind: FactUserActivity, OccurredAt: cutoff.Add(-time.Nanosecond), Source: "server_activity", SourceReference: "old", AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion},
		{Key: "boundary", OrgID: "org:a", ActorSubject: "boundary", Kind: FactUserActivity, OccurredAt: cutoff, Source: "server_activity", SourceReference: "boundary", AttributionSource: "authenticated_resource_ownership", RuleVersion: RuleVersion},
	} {
		if _, err := store.RecordFact(ctx, fact); err != nil {
			t.Fatal(err)
		}
	}
	for _, item := range []struct {
		id uuid.UUID
		at time.Time
	}{{uuid.New(), cutoff.Add(-time.Nanosecond)}, {uuid.New(), cutoff}} {
		if _, err := store.database.Pool.Exec(ctx, `INSERT INTO adoption_event_receipts
			(org_id,actor_subject,event_id,contract_version,request_hash,fact_key,received_at)
			VALUES ('org:a',$1,$2,'v1','fixture',$3,$4)`, item.id.String(), item.id, "fixture:"+item.id.String(), item.at); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.database.Pool.Exec(ctx, `INSERT INTO adoption_rolling_aggregates
		(scope,org_id,window_key,as_of,rule_version,active_users,logins,active_organizations,actively_managed_clusters) VALUES
		('organization','org:a','24h',$1,$3,0,0,0,0),('organization','org:a','24h',$2,$3,0,0,0,0)`, cutoff.Add(-time.Nanosecond), cutoff, RuleVersion); err != nil {
		t.Fatal(err)
	}
	monthCutoff := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -12, 0)
	if _, err := store.database.Pool.Exec(ctx, `INSERT INTO adoption_org_daily
		(day,org_id,rule_version,active_users,logins,active_organization,actively_managed_clusters) VALUES
		($1,'org:a',$3,0,0,false,0),($2,'org:a',$3,0,0,false,0)`, monthCutoff.AddDate(0, 0, -1), monthCutoff, RuleVersion); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PruneRetention(ctx, now, 500); err != nil {
		t.Fatal(err)
	}
	assertCount := func(query string, args ...any) int {
		t.Helper()
		var count int
		if err := store.database.Pool.QueryRow(ctx, query, args...).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	if got := assertCount(`SELECT count(*) FROM adoption_activity_facts WHERE fact_key='old'`); got != 0 {
		t.Errorf("old fact count = %d, want 0", got)
	}
	if got := assertCount(`SELECT count(*) FROM adoption_activity_facts WHERE fact_key='boundary'`); got != 1 {
		t.Errorf("boundary fact count = %d, want 1", got)
	}
	if got := assertCount(`SELECT count(*) FROM adoption_event_receipts WHERE received_at < $1`, cutoff); got != 0 {
		t.Errorf("old receipts = %d, want 0", got)
	}
	if got := assertCount(`SELECT count(*) FROM adoption_event_receipts WHERE received_at = $1`, cutoff); got != 1 {
		t.Errorf("boundary receipts = %d, want 1", got)
	}
	if got := assertCount(`SELECT count(*) FROM adoption_rolling_aggregates WHERE as_of < $1`, cutoff); got != 0 {
		t.Errorf("old rolling rows = %d, want 0", got)
	}
	if got := assertCount(`SELECT count(*) FROM adoption_org_daily WHERE day < $1`, monthCutoff); got != 0 {
		t.Errorf("old daily rows = %d, want 0", got)
	}
	if got := assertCount(`SELECT count(*) FROM adoption_org_daily WHERE day = $1`, monthCutoff); got != 1 {
		t.Errorf("month-boundary daily rows = %d, want 1", got)
	}
}
