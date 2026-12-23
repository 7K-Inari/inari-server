package extensionhost

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"

	extensionv1 "github.com/7K-Inari/inari-api/contract/extension/v1"
	"gopkg.in/yaml.v3"
)

// ContractPolicy is the server-owned extension compatibility policy.
type ContractPolicy struct {
	pluginContracts []string
	uiHostAPIs      []string
}

func DefaultContractPolicy() ContractPolicy {
	return ContractPolicy{pluginContracts: []string{extensionv1.BackendContractV1}, uiHostAPIs: []string{extensionv1.UIHostAPIV1}}
}

func NewContractPolicy(pluginContracts, uiHostAPIs []string) (ContractPolicy, error) {
	plugins, err := extensionv1.NormalizeSupportSet(pluginContracts)
	if err != nil {
		return ContractPolicy{}, err
	}
	uis, err := extensionv1.NormalizeSupportSet(uiHostAPIs)
	if err != nil {
		return ContractPolicy{}, err
	}
	return ContractPolicy{pluginContracts: plugins, uiHostAPIs: uis}, nil
}

func (p ContractPolicy) withDefaults() ContractPolicy {
	if p.pluginContracts == nil {
		p.pluginContracts = []string{extensionv1.BackendContractV1}
	}
	if p.uiHostAPIs == nil {
		p.uiHostAPIs = []string{extensionv1.UIHostAPIV1}
	}
	return p
}

func (p ContractPolicy) PluginContracts() []string {
	return append([]string(nil), p.withDefaults().pluginContracts...)
}

func (p ContractPolicy) UIHostAPIs() []string {
	return append([]string(nil), p.withDefaults().uiHostAPIs...)
}

func manifestMappingValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

func hasDuplicateManifestKeys(node *yaml.Node) bool {
	if node == nil {
		return false
	}
	if node.Kind == yaml.MappingNode {
		seen := map[string]bool{}
		for i := 0; i+1 < len(node.Content); i += 2 {
			key := node.Content[i].Value
			if seen[key] {
				return true
			}
			seen[key] = true
		}
	}
	for _, child := range node.Content {
		if hasDuplicateManifestKeys(child) {
			return true
		}
	}
	return false
}

// missingBackendDeclaration performs structural decoding only, allowing the
// requested backend presence check to precede inari-api v0.8.0's validation of
// both declaration halves. Malformed documents defer to DecodeSpec. PR C owns
// the shared sequencing fix; PR D removes this temporary server adapter.
func missingBackendDeclaration(raw json.RawMessage) bool {
	var root yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&root); err != nil {
		return false
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		return false
	}
	if len(root.Content) != 1 || hasDuplicateManifestKeys(root.Content[0]) {
		return false
	}
	node := root.Content[0]
	if node.Kind != yaml.MappingNode {
		return false
	}
	if spec := manifestMappingValue(node, "spec"); spec != nil {
		node = spec
	}
	if node.Kind != yaml.MappingNode {
		return false
	}
	contracts := manifestMappingValue(node, "contracts")
	if contracts == nil {
		return true
	}
	if contracts.Kind != yaml.MappingNode {
		return false
	}
	var decoded extensionv1.Contracts
	if err := contracts.Decode(&decoded); err != nil {
		return false
	}
	return decoded.Backend == nil
}

func (p ContractPolicy) ValidateBackendManifest(raw json.RawMessage) (*extensionv1.Contracts, error) {
	p = p.withDefaults()
	if missingBackendDeclaration(raw) {
		return nil, extensionv1.NewContractError(extensionv1.CodeContractRequired, "spec.contracts.backend", "declaration is required for backend registration")
	}
	contracts, err := extensionv1.DecodeSpec(raw)
	if err != nil {
		return nil, err
	}
	if contracts == nil || contracts.Backend == nil {
		return nil, extensionv1.NewContractError(extensionv1.CodeContractRequired, "spec.contracts.backend", "declaration is required for backend registration")
	}
	if err := extensionv1.ValidateDeclaration(contracts, true, false, true); err != nil {
		return nil, err
	}
	if !extensionv1.Intersects(contracts.Backend, p.pluginContracts) {
		return nil, extensionv1.NewContractError(
			extensionv1.CodeContractUnsupported,
			"spec.contracts.backend",
			"no supported contract intersection (declared [%s]; server supports [%s])",
			strings.Join(contracts.Backend, ", "), strings.Join(p.pluginContracts, ", "),
		)
	}
	return contracts, nil
}

func (p ContractPolicy) ValidateUIContracts(contracts *extensionv1.Contracts) (*extensionv1.Contracts, error) {
	p = p.withDefaults()
	if contracts == nil || contracts.UI == nil {
		return nil, extensionv1.NewContractError(extensionv1.CodeContractRequired, "spec.contracts.ui", "declaration is required for UI registration")
	}
	if err := extensionv1.ValidateDeclaration(contracts, false, true, true); err != nil {
		return nil, err
	}
	supported := false
	for _, id := range p.uiHostAPIs {
		if contracts.UI.HostAPI == id {
			supported = true
			break
		}
	}
	if !supported {
		return nil, extensionv1.NewContractError(
			extensionv1.CodeContractUnsupported,
			"spec.contracts.ui.hostApi",
			"unsupported UI host API %q (server supports [%s])",
			contracts.UI.HostAPI, strings.Join(p.uiHostAPIs, ", "),
		)
	}
	return contracts, nil
}
