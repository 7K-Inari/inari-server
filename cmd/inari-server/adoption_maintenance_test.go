package main

import (
	"testing"
	"time"
)

func TestParseAdoptionMaintenance(t *testing.T) {
	request, handled, err := parseMaintenance([]string{"adoption", "backfill", "--from", "2026-01-01T00:00:00Z", "--to", "2026-02-01T00:00:00Z", "--batch", "25", "--max-batches", "4", "--org", "org:a"}, nil)
	if err != nil || !handled {
		t.Fatalf("parse adoption backfill handled=%t err=%v", handled, err)
	}
	if request.operation != "adoption-backfill" {
		t.Errorf("operation = %q, want adoption-backfill", request.operation)
	}
	backfill := request.adoption
	if backfill.Batch != 25 || backfill.MaxBatches != 4 || backfill.OrgID != "org:a" || backfill.From.IsZero() || backfill.To.IsZero() || backfill.Verify {
		t.Errorf("backfill request = %+v", backfill)
	}
	verify, handled, err := parseMaintenance([]string{"adoption", "verify", "--from", "2026-01-01T00:00:00Z", "--to", "2026-02-01T00:00:00Z"}, nil)
	if err != nil || !handled || !verify.adoption.Verify {
		t.Errorf("parse adoption verify handled=%t verify=%+v err=%v", handled, verify.adoption, err)
	}
	for _, args := range [][]string{
		{"adoption", "backfill", "--to", "2026-02-01T00:00:00Z"},
		{"adoption", "backfill", "--from", "2026-01-01T00:00:00Z"},
		{"adoption", "backfill", "--from", "2026-01-01T00:00:00Z", "--to", "2026-02-01T00:00:00Z", "--batch", "501"},
	} {
		if _, handled, err := parseMaintenance(args, nil); !handled || err == nil {
			t.Errorf("invalid adoption args %v handled=%t err=%v", args, handled, err)
		}
	}
	if backfill.From.Location() != time.UTC {
		t.Errorf("backfill From location = %v, want UTC", backfill.From.Location())
	}
}
