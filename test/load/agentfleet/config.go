package agentfleet

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
)

// Scenario contains the predeclared, non-relaxable load and gate contract.
type Scenario struct {
	ID                       string  `json:"id"`
	DurationSeconds          int     `json:"durationSeconds"`
	Agents                   int     `json:"agents"`
	Instances                int     `json:"instances"`
	ActiveSyncs              int     `json:"activeSyncs,omitempty"`
	ChurnAgents              int     `json:"churnAgents,omitempty"`
	ChurnCycles              int     `json:"churnCycles,omitempty"`
	OverlayOf                string  `json:"overlayOf,omitempty"`
	APIRate                  int     `json:"apiRate,omitempty"`
	APIReadP95MS             int     `json:"apiReadP95Ms,omitempty"`
	APIReadP99MS             int     `json:"apiReadP99Ms,omitempty"`
	AckP95MS                 int     `json:"ackP95Ms,omitempty"`
	AckP99MS                 int     `json:"ackP99Ms,omitempty"`
	SyncTimeoutSeconds       int     `json:"syncTimeoutSeconds,omitempty"`
	RotationReconnectSeconds int     `json:"rotationReconnectSeconds,omitempty"`
	StreamStartSeconds       int     `json:"streamStartSeconds,omitempty"`
	FleetResyncSeconds       int     `json:"fleetResyncSeconds,omitempty"`
	TokenP95MS               int     `json:"tokenP95Ms,omitempty"`
	TokenFailureRate         float64 `json:"tokenFailureRate,omitempty"`
}

func ApprovedScenarios() []Scenario {
	return []Scenario{
		{ID: "S1", DurationSeconds: 3600, Agents: 100, Instances: 5000, APIRate: 50, APIReadP95MS: 500, APIReadP99MS: 2000, RotationReconnectSeconds: 30},
		{ID: "S2", DurationSeconds: 300, Agents: 100, Instances: 5000, ActiveSyncs: 50, APIRate: 50, APIReadP95MS: 500, APIReadP99MS: 2000, AckP95MS: 2000, AckP99MS: 5000, SyncTimeoutSeconds: 120},
		{ID: "S3", DurationSeconds: 900, Agents: 100, Instances: 5000, ChurnAgents: 10, ChurnCycles: 3, APIRate: 50, APIReadP95MS: 500, APIReadP99MS: 2000, SyncTimeoutSeconds: 120},
		{ID: "S4", DurationSeconds: 300, Agents: 100, Instances: 5000, ActiveSyncs: 100, StreamStartSeconds: 120, FleetResyncSeconds: 300, TokenP95MS: 2000, TokenFailureRate: 0.02},
		{ID: "S5", DurationSeconds: 660, Agents: 100, Instances: 5000, OverlayOf: "S1", APIRate: 50, APIReadP95MS: 500, APIReadP99MS: 2000, TokenP95MS: 2000, TokenFailureRate: 0.02},
	}
}

func LoadScenarios(path string) ([]Scenario, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	var scenarios []Scenario
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&scenarios); err != nil {
		return nil, err
	}
	if err := ValidateScenarios(scenarios); err != nil {
		return nil, err
	}
	return scenarios, nil
}

// ValidateScenarios deliberately compares the complete approved contract, not
// merely upper bounds, so neither duration nor threshold can be weakened.
func ValidateScenarios(scenarios []Scenario) error {
	if !reflect.DeepEqual(scenarios, ApprovedScenarios()) {
		return errors.New("agentfleet: scenario contract differs from the approved S1-S5 gates")
	}
	return nil
}
