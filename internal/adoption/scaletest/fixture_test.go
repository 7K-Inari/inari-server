package scaletest

import "testing"

func TestCuratedReadScheduleMatchesApprovedProfile(t *testing.T) {
	want := map[string]ReadAllocation{
		"listCatalog":          {Current: 8000, Previous: 2000, DistinctActors: 10000},
		"getCatalogItem":       {Current: 4000, Previous: 1000, DistinctActors: 5000},
		"getSourceCatalogItem": {Current: 4000, Previous: 1000, DistinctActors: 5000},
		"listTemplates":        {Current: 8000, Previous: 2000, DistinctActors: 10000},
		"getTemplate":          {Current: 8000, Previous: 2000, DistinctActors: 10000},
		"getSourceTemplate":    {Current: 8000, Previous: 2000, DistinctActors: 10000},
	}
	got := CuratedReadSchedule()
	if len(got) != len(want) {
		t.Fatalf("operation count = %d, want %d", len(got), len(want))
	}
	total, current, previous := 0, 0, 0
	for _, allocation := range got {
		expected, ok := want[allocation.Operation]
		if !ok {
			t.Errorf("unexpected operation %q", allocation.Operation)
			continue
		}
		if allocation.Current != expected.Current || allocation.Previous != expected.Previous || allocation.DistinctActors != expected.DistinctActors {
			t.Errorf("%s allocation = %+v, want %+v", allocation.Operation, allocation, expected)
		}
		total += allocation.Current + allocation.Previous
		current += allocation.Current
		previous += allocation.Previous
	}
	if total != 50000 || current != 40000 || previous != 10000 {
		t.Errorf("curated reads total/current/previous = %d/%d/%d, want 50000/40000/10000", total, current, previous)
	}
}

func TestNarrowActorScheduleHasNoDistinctUserInflation(t *testing.T) {
	perActor := CuratedReadsPerActor()
	if len(perActor) != 10000 {
		t.Fatalf("actor positions = %d, want 10000", len(perActor))
	}
	total := 0
	for actor, count := range perActor {
		if count != 5 {
			t.Fatalf("actor position %d read count = %d, want 5", actor, count)
		}
		total += count
	}
	if total != 50000 {
		t.Errorf("actor schedule total = %d, want 50000", total)
	}
	current, previous := LoginWindowAllocation()
	if current != 40000 || previous != 10000 || current+previous != 50000 {
		t.Errorf("login current/previous = %d/%d, want 40000/10000", current, previous)
	}
}

func TestNegativeControlScheduleIsExact(t *testing.T) {
	want := map[string]int{
		"unapproved_read_polling": 2000,
		"token_refresh":           2000,
		"machine_approved_read":   2000,
		"impersonated_write":      2000,
		"heartbeat_status_audit":  2000,
	}
	got := NegativeControlSchedule()
	if len(got) != len(want) {
		t.Fatalf("negative-control categories = %d, want %d", len(got), len(want))
	}
	total := 0
	for _, allocation := range got {
		if want[allocation.Category] != allocation.Count {
			t.Errorf("%s count = %d, want %d", allocation.Category, allocation.Count, want[allocation.Category])
		}
		total += allocation.Count
	}
	if total != 10000 {
		t.Errorf("negative-control total = %d, want 10000", total)
	}
}
