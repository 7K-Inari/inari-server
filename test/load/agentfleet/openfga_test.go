package agentfleet

import "testing"

func TestParentAssignmentsCoverEveryFixtureObject(t *testing.T) {
	fixture, err := GenerateFleet(validCapturedShape(), "e2e-run-load", "org:e2e")
	if err != nil {
		t.Fatal(err)
	}
	tuples := ParentAssignments(fixture)
	if len(tuples) != 5101 {
		t.Fatalf("tuple count = %d, want 100 clusters + 5000 instances + 1 extension", len(tuples))
	}
	seenCluster, seenInstance, seenExtension := false, false, false
	for _, tuple := range tuples {
		switch tuple.Object {
		case "cluster:e2e-run-load-c000":
			seenCluster = tuple.User == "organization:e2e"
		case "resource_instance:" + fixture.Instances[0].ID:
			seenInstance = tuple.User == "cluster:e2e-run-load-c000"
		case "extension:e2e-run-load-command":
			seenExtension = true
		}
	}
	if !seenCluster || !seenInstance || !seenExtension {
		t.Fatalf("missing parent assignments: cluster=%v instance=%v extension=%v", seenCluster, seenInstance, seenExtension)
	}
}
