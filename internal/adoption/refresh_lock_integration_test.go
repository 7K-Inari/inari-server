//go:build integration

package adoption

import (
	"context"
	"testing"
	"time"
)

func TestRefreshWaitsForInFlightFactWriter(t *testing.T) {
	store := newAdoptionDatabase(t)
	ctx := context.Background()
	asOf := BucketStart(time.Now().UTC())
	writer, err := store.database.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback(ctx) }()
	if _, err := writer.Exec(ctx, `INSERT INTO adoption_activity_facts
		(fact_key,org_id,actor_subject,kind,occurred_at,source,source_reference,attribution_source,rule_version)
		VALUES ('blocked-writer','org:a','subject','user_activity',$1,'server_activity','blocked','authenticated_resource_ownership',$2)`,
		asOf.Add(-time.Hour), RuleVersion); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- store.Refresh(context.Background(), asOf) }()
	completedEarly := false
	select {
	case err := <-done:
		completedEarly = true
		if err != nil {
			t.Errorf("Refresh before writer commit: %v", err)
		}
	case <-time.After(250 * time.Millisecond):
	}
	if err := writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if !completedEarly {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("Refresh did not resume after writer commit")
		}
	}
	if completedEarly {
		t.Fatal("Refresh published while an in-flight fact writer could still commit")
	}
}
