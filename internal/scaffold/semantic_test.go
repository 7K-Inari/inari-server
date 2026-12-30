package scaffold

import "testing"

func TestSemanticRunRefRequiresCanonicalRunID(t *testing.T) {
	ref, err := semanticRunRef("org:a", "run:01HY8C5K0M3V0F4E6J7N8P9Q2R")
	if err != nil {
		t.Fatal(err)
	}
	if ref.OrgID != "org:a" || ref.Kind != "scaffold_run" || ref.ID != "01HY8C5K0M3V0F4E6J7N8P9Q2R" {
		t.Fatalf("run ref = %+v", ref)
	}
	for _, runID := range []string{"", "01HY8C5K0M3V0F4E6J7N8P9Q2R", "run:", "run:run:abc", "run:bad id", "run:bad\nid"} {
		t.Run(runID, func(t *testing.T) {
			if _, err := semanticRunRef("org:a", runID); err == nil {
				t.Fatalf("malformed run ID %q was accepted", runID)
			}
		})
	}
}
