//go:build integration

package db

import (
	"context"
	"testing"
)

func TestAdoptionAnalyticsSchemaAndRiceImmutability(t *testing.T) {
	fixture := newSchemaFixture(t)
	ctx := context.Background()
	tables := []string{
		"adoption_event_receipts",
		"adoption_activity_facts",
		"adoption_activity_buckets",
		"adoption_window_members",
		"adoption_rolling_aggregates",
		"adoption_feature_rolling",
		"adoption_org_daily",
		"adoption_feature_daily",
		"adoption_ingest_cursors",
		"adoption_refresh_state",
		"rice_proposals",
		"rice_revisions",
		"rice_reach_snapshots",
	}
	for _, table := range tables {
		var present bool
		if err := fixture.db.Pool.QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", "public."+table).Scan(&present); err != nil {
			t.Fatal(err)
		}
		if !present {
			t.Errorf("required analytics table %s is absent", table)
		}
	}
	if t.Failed() {
		return
	}

	if _, err := fixture.db.Pool.Exec(ctx, `INSERT INTO organizations (id,slug,display_name,keycloak_org_id)
		VALUES ('org:rice','rice','Rice','kc-rice')`); err != nil {
		t.Fatal(err)
	}
	var proposalID string
	if err := fixture.db.Pool.QueryRow(ctx, `INSERT INTO rice_proposals
		(owner_scope,org_id,title,description,current_revision) VALUES
		('organization','org:rice','Reduce setup time','Draft',1) RETURNING id`).Scan(&proposalID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.db.Pool.Exec(ctx, `INSERT INTO rice_revisions
		(proposal_id,revision,title,description,status,impact,confidence,effort,score,change_kind)
		VALUES ($1,1,'Reduce setup time','Draft','draft',2,80,4,40,'proposal_created')`, proposalID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.db.Pool.Exec(ctx, `INSERT INTO rice_reach_snapshots
		(proposal_id,revision,population,owner_scope,org_id,window_key,window_start,window_end,value,
		 source_query_version,aggregate_as_of,evaluated_at,rule_version)
		VALUES ($1,1,'active_users','organization','org:rice','24h',now()-interval '24 hours',now(),100,
		 'reach.org.active_users.v1',now(),now(),'adoption-rules-v1')`, proposalID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.db.Pool.Exec(ctx, `UPDATE rice_revisions SET title='changed' WHERE proposal_id=$1`, proposalID); err == nil {
		t.Error("direct revision update succeeded; immutable history required")
	}
	if _, err := fixture.db.Pool.Exec(ctx, `DELETE FROM rice_reach_snapshots WHERE proposal_id=$1`, proposalID); err == nil {
		t.Error("direct Reach snapshot delete succeeded; immutable history required")
	}
	if _, err := fixture.db.Pool.Exec(ctx, `DELETE FROM organizations WHERE id='org:rice'`); err != nil {
		t.Fatalf("organization deletion must end RICE record lifetime through cascades: %v", err)
	}
	var remaining int
	if err := fixture.db.Pool.QueryRow(ctx, `SELECT count(*) FROM rice_proposals WHERE id=$1`, proposalID).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Errorf("RICE proposal rows remaining after organization deletion = %d, want 0", remaining)
	}
}
