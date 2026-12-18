package agentfleet

import (
	"path/filepath"
	"testing"
)

func TestApprovedScenarioGatesArePinned(t *testing.T) {
	scenarios := ApprovedScenarios()
	if len(scenarios) != 5 {
		t.Fatalf("scenario count = %d, want 5", len(scenarios))
	}
	byID := map[string]Scenario{}
	for _, scenario := range scenarios {
		byID[scenario.ID] = scenario
	}
	if byID["S1"].DurationSeconds != 3600 || byID["S1"].Agents != 100 || byID["S1"].Instances != 5000 || byID["S1"].RotationReconnectSeconds != 30 {
		t.Fatalf("S1 contract changed: %+v", byID["S1"])
	}
	if byID["S2"].ActiveSyncs != 50 || byID["S2"].SyncTimeoutSeconds != 120 || byID["S2"].AckP95MS != 2000 || byID["S2"].AckP99MS != 5000 {
		t.Fatalf("S2 contract changed: %+v", byID["S2"])
	}
	if byID["S3"].ChurnAgents != 10 || byID["S3"].ChurnCycles != 3 || byID["S3"].DurationSeconds != 900 {
		t.Fatalf("S3 contract changed: %+v", byID["S3"])
	}
	if byID["S4"].StreamStartSeconds != 120 || byID["S4"].FleetResyncSeconds != 300 || byID["S4"].TokenP95MS != 2000 || byID["S4"].TokenFailureRate != 0.02 {
		t.Fatalf("S4 contract changed: %+v", byID["S4"])
	}
	if byID["S5"].OverlayOf != "S1" || byID["S5"].DurationSeconds != 660 {
		t.Fatalf("S5 must be the declared S1 overlay: %+v", byID["S5"])
	}
	for _, id := range []string{"S1", "S3", "S5"} {
		if byID[id].APIReadP95MS != 500 || byID[id].APIReadP99MS != 2000 {
			t.Fatalf("%s API gates changed: %+v", id, byID[id])
		}
	}

	loaded, err := LoadScenarios(filepath.Join("scenarios.json"))
	if err != nil || len(loaded) != len(scenarios) {
		t.Fatalf("LoadScenarios len=%d err=%v", len(loaded), err)
	}
}

func TestScenarioRejectsThresholdRelaxation(t *testing.T) {
	scenarios := ApprovedScenarios()
	scenarios[0].APIReadP95MS++
	if err := ValidateScenarios(scenarios); err == nil {
		t.Fatal("relaxed API threshold passed")
	}
	if err := ValidateScenarios(scenarios[:4]); err == nil {
		t.Fatal("missing scenario passed")
	}
}
