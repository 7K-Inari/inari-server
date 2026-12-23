package extensionhost

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	extensionv1 "github.com/7K-Inari/inari-api/contract/extension/v1"
)

func TestContractPolicyNormalizeAndDefensiveCopies(t *testing.T) {
	policy, err := NewContractPolicy(
		[]string{" inari.plugin.v2 ", "inari.plugin.v1"},
		[]string{"inari.ui.v2", "inari.ui.v1"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if got := policy.PluginContracts(); !reflect.DeepEqual(got, []string{"inari.plugin.v1", "inari.plugin.v2"}) {
		t.Fatalf("plugin contracts = %v", got)
	}
	if got := policy.UIHostAPIs(); !reflect.DeepEqual(got, []string{"inari.ui.v1", "inari.ui.v2"}) {
		t.Fatalf("UI host APIs = %v", got)
	}
	plugins := policy.PluginContracts()
	plugins[0] = "mutated"
	if policy.PluginContracts()[0] != "inari.plugin.v1" {
		t.Fatal("policy slice was mutable")
	}
	for _, tc := range []struct{ plugins, uis []string }{
		{nil, []string{extensionv1.UIHostAPIV1}},
		{[]string{extensionv1.BackendContractV1}, nil},
		{[]string{"bad"}, []string{extensionv1.UIHostAPIV1}},
		{[]string{extensionv1.BackendContractV1, extensionv1.BackendContractV1}, []string{extensionv1.UIHostAPIV1}},
	} {
		if _, err := NewContractPolicy(tc.plugins, tc.uis); err == nil {
			t.Fatalf("NewContractPolicy(%v, %v) accepted invalid input", tc.plugins, tc.uis)
		}
	}
}

func TestContractPolicyBackendValidation(t *testing.T) {
	policy := DefaultContractPolicy()
	valid, err := policy.ValidateBackendManifest(json.RawMessage(`{"contracts":{"backend":["inari.plugin.v1","inari.plugin.v2"]}}`))
	if err != nil || valid == nil || len(valid.Backend) != 2 {
		t.Fatalf("valid = %#v, %v", valid, err)
	}
	for _, tc := range []struct {
		name string
		raw  string
		code extensionv1.ContractErrorCode
	}{
		{"missing declaration", `{"auth":{}}`, extensionv1.CodeContractRequired},
		{"empty declaration", `{}`, extensionv1.CodeContractRequired},
		{"empty contracts object", `{"contracts":{}}`, extensionv1.CodeContractRequired},
		{"unsupported", `{"contracts":{"backend":["inari.plugin.v2"]}}`, extensionv1.CodeContractUnsupported},
		{"empty backend", `{"contracts":{"backend":[]}}`, extensionv1.CodeContractMalformed},
		{"null contracts", `{"contracts":null}`, extensionv1.CodeContractMalformed},
		{"duplicate keys", `{"auth":{},"auth":{}}`, extensionv1.CodeContractMalformed},
		{"multiple documents", "{}\n---\n{}", extensionv1.CodeContractMalformed},
		{"missing backend", `{"contracts":{"ui":{"sdk":"^0.1.8","hostApi":"inari.ui.v1"}}}`, extensionv1.CodeContractRequired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := policy.ValidateBackendManifest(json.RawMessage(tc.raw))
			var contractErr *extensionv1.ContractError
			if !errors.As(err, &contractErr) || contractErr.Code != tc.code {
				t.Fatalf("error = %#v, want %s", err, tc.code)
			}
		})
	}
}

func TestContractPolicyBackendStructuralTypeErrorsRemainMalformed(t *testing.T) {
	policy := DefaultContractPolicy()
	for _, raw := range []string{
		`{"contracts":{"ui":"not-an-object"}}`,
		`{"spec":{"contracts":{"ui":[]}}}`,
	} {
		_, err := policy.ValidateBackendManifest(json.RawMessage(raw))
		var contractErr *extensionv1.ContractError
		if !errors.As(err, &contractErr) || contractErr.Code != extensionv1.CodeContractMalformed || contractErr.Path != "spec.contracts" {
			t.Errorf("raw = %s; error = %#v, want %s at spec.contracts", raw, err, extensionv1.CodeContractMalformed)
		}
	}
}

func TestContractPolicyRequestedPresencePrecedesOtherHalfValidation(t *testing.T) {
	policy := DefaultContractPolicy()
	for _, tc := range []struct {
		name     string
		validate func() error
		path     string
	}{
		{
			name: "missing backend with malformed UI",
			validate: func() error {
				_, err := policy.ValidateBackendManifest(json.RawMessage(`{"contracts":{"ui":{"sdk":"bad","hostApi":"inari.ui.v1"}}}`))
				return err
			},
			path: "spec.contracts.backend",
		},
		{
			name: "missing UI with malformed backend",
			validate: func() error {
				_, err := policy.ValidateUIContracts(&extensionv1.Contracts{Backend: []string{"not-a-contract"}})
				return err
			},
			path: "spec.contracts.ui",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.validate()
			var contractErr *extensionv1.ContractError
			if !errors.As(err, &contractErr) || contractErr.Code != extensionv1.CodeContractRequired || contractErr.Path != tc.path {
				t.Fatalf("error = %#v, want %s at %s", err, extensionv1.CodeContractRequired, tc.path)
			}
		})
	}
}

func TestContractPolicyUIValidation(t *testing.T) {
	policy := DefaultContractPolicy()
	valid := &extensionv1.Contracts{UI: &extensionv1.UIContract{SDK: ">=0.1.8 <2.0.0", HostAPI: extensionv1.UIHostAPIV1}}
	if got, err := policy.ValidateUIContracts(valid); err != nil || got == nil {
		t.Fatalf("valid UI = %#v, %v", got, err)
	}
	for _, tc := range []struct {
		name      string
		contracts *extensionv1.Contracts
		code      extensionv1.ContractErrorCode
	}{
		{"missing declaration", nil, extensionv1.CodeContractRequired},
		{"empty declaration", &extensionv1.Contracts{}, extensionv1.CodeContractRequired},
		{"unsupported", &extensionv1.Contracts{UI: &extensionv1.UIContract{SDK: "^0.1.8", HostAPI: "inari.ui.v2"}}, extensionv1.CodeContractUnsupported},
		{"malformed range", &extensionv1.Contracts{UI: &extensionv1.UIContract{SDK: "bad", HostAPI: extensionv1.UIHostAPIV1}}, extensionv1.CodeContractMalformed},
		{"empty UI", &extensionv1.Contracts{UI: &extensionv1.UIContract{}}, extensionv1.CodeContractMalformed},
		{"missing UI", &extensionv1.Contracts{Backend: []string{extensionv1.BackendContractV1}}, extensionv1.CodeContractRequired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := policy.ValidateUIContracts(tc.contracts)
			var contractErr *extensionv1.ContractError
			if !errors.As(err, &contractErr) || contractErr.Code != tc.code {
				t.Fatalf("error = %#v, want %s", err, tc.code)
			}
		})
	}
}
