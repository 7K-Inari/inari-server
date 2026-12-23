package authz

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	openfga "github.com/openfga/go-sdk"
	"github.com/openfga/go-sdk/client"
)

// ModelV1Version pins the reviewed content hash of ModelV1.
const ModelV1Version = "v1-sha256-557d0654c5f62630c7221ac48ed3ed6089d46b260702ac39d3ab6ce76b952752"

const modelVersionPrefix = "v1-sha256-"

// ModelExport is the deterministic, inspectable release document.
type ModelExport struct {
	Version string                                      `json:"version"`
	SHA256  string                                      `json:"sha256"`
	Model   client.ClientWriteAuthorizationModelRequest `json:"model"`
}

// ValidateModelV1Release rejects a canonical model that no longer matches its
// reviewed release pin.
func ValidateModelV1Release() error {
	digest, err := modelContentDigest(ModelV1())
	if err != nil {
		return err
	}
	if ModelV1Version != modelVersionPrefix+digest {
		return fmt.Errorf("authz: model release drift: pinned %q does not match canonical content %q", ModelV1Version, modelVersionPrefix+digest)
	}
	return nil
}

// MarshalModelV1Export renders the inspectable versioned JSON model export.
func MarshalModelV1Export() ([]byte, error) {
	model := canonicalModel(ModelV1())
	digest, err := modelContentDigest(model)
	if err != nil {
		return nil, err
	}
	encoded, err := json.MarshalIndent(ModelExport{Version: ModelV1Version, SHA256: digest, Model: model}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("authz: marshal model export: %w", err)
	}
	return append(encoded, '\n'), nil
}

func canonicalModel(model client.ClientWriteAuthorizationModelRequest) client.ClientWriteAuthorizationModelRequest {
	if model.Conditions != nil && len(*model.Conditions) == 0 {
		model.Conditions = nil
	}
	sort.Slice(model.TypeDefinitions, func(i, j int) bool { return model.TypeDefinitions[i].Type < model.TypeDefinitions[j].Type })
	for i := range model.TypeDefinitions {
		definition := &model.TypeDefinitions[i]
		if definition.Relations != nil {
			for name, userset := range *definition.Relations {
				(*definition.Relations)[name] = canonicalUserset(userset)
			}
			if len(*definition.Relations) == 0 {
				definition.Relations = nil
			}
		}
		if definition.Metadata == nil {
			continue
		}
		definition.Metadata.SourceInfo = nil
		if definition.Metadata.Module != nil && *definition.Metadata.Module == "" {
			definition.Metadata.Module = nil
		}
		if definition.Metadata.Relations != nil {
			for name, metadata := range *definition.Metadata.Relations {
				metadata.SourceInfo = nil
				if metadata.DirectlyRelatedUserTypes != nil {
					for i := range *metadata.DirectlyRelatedUserTypes {
						reference := &(*metadata.DirectlyRelatedUserTypes)[i]
						if reference.Condition != nil && *reference.Condition == "" {
							reference.Condition = nil
						}
					}
				}
				if metadata.Module != nil && *metadata.Module == "" {
					metadata.Module = nil
				}
				if metadata.DirectlyRelatedUserTypes != nil {
					references := *metadata.DirectlyRelatedUserTypes
					sort.Slice(references, func(i, j int) bool {
						if references[i].Type != references[j].Type {
							return references[i].Type < references[j].Type
						}
						return stringValue(references[i].Relation) < stringValue(references[j].Relation)
					})
					if len(references) == 0 {
						metadata.DirectlyRelatedUserTypes = nil
					}
				}
				(*definition.Metadata.Relations)[name] = metadata
			}
			if len(*definition.Metadata.Relations) == 0 {
				definition.Metadata.Relations = nil
			}
		}
		if definition.Metadata.Relations == nil && definition.Metadata.Module == nil && definition.Metadata.SourceInfo == nil {
			definition.Metadata = nil
		}
	}
	return model
}

func canonicalUserset(userset openfga.Userset) openfga.Userset {
	if userset.ComputedUserset != nil {
		canonicalObjectRelation(userset.ComputedUserset)
	}
	if userset.TupleToUserset != nil {
		canonicalObjectRelation(&userset.TupleToUserset.Tupleset)
		canonicalObjectRelation(&userset.TupleToUserset.ComputedUserset)
	}
	for _, children := range []*openfga.Usersets{userset.Union, userset.Intersection} {
		if children == nil {
			continue
		}
		for i := range children.Child {
			children.Child[i] = canonicalUserset(children.Child[i])
		}
		sort.Slice(children.Child, func(i, j int) bool {
			left, _ := json.Marshal(children.Child[i])
			right, _ := json.Marshal(children.Child[j])
			return string(left) < string(right)
		})
	}
	if userset.Difference != nil {
		userset.Difference.Base = canonicalUserset(userset.Difference.Base)
		userset.Difference.Subtract = canonicalUserset(userset.Difference.Subtract)
	}
	return userset
}

func canonicalObjectRelation(relation *openfga.ObjectRelation) {
	if relation.Object != nil && *relation.Object == "" {
		relation.Object = nil
	}
}

func stringValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func modelContentDigest(model client.ClientWriteAuthorizationModelRequest) (string, error) {
	encoded, err := json.Marshal(canonicalModel(model))
	if err != nil {
		return "", fmt.Errorf("authz: canonical model JSON: %w", err)
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

func requestFromAuthorizationModel(model openfga.AuthorizationModel) client.ClientWriteAuthorizationModelRequest {
	return client.ClientWriteAuthorizationModelRequest{
		SchemaVersion:   model.SchemaVersion,
		TypeDefinitions: model.TypeDefinitions,
		Conditions:      model.Conditions,
	}
}

func (s *OpenFGAStore) selectModel(ctx context.Context, create bool) error {
	if err := ValidateModelV1Release(); err != nil {
		return err
	}
	expected, err := modelContentDigest(ModelV1())
	if err != nil {
		return err
	}
	var matchingIDs []string
	var token *string
	for {
		opts := client.ClientReadAuthorizationModelsOptions{PageSize: openfga.PtrInt32(100)}
		if token != nil {
			opts.ContinuationToken = token
		}
		response, err := s.client.ReadAuthorizationModels(ctx).Options(opts).Execute()
		if err != nil {
			return fmt.Errorf("authz: list authorization models: %w", err)
		}
		for _, model := range response.AuthorizationModels {
			digest, err := modelContentDigest(requestFromAuthorizationModel(model))
			if err != nil {
				return err
			}
			if digest == expected {
				matchingIDs = append(matchingIDs, model.Id)
			}
		}
		if response.ContinuationToken == nil || *response.ContinuationToken == "" {
			break
		}
		token = response.ContinuationToken
	}
	if len(matchingIDs) > 0 {
		sort.Strings(matchingIDs)
		s.modelID = matchingIDs[0]
		s.modelVersion = ModelV1Version
		return s.client.SetAuthorizationModelId(s.modelID)
	}
	if !create {
		return fmt.Errorf("authz: compatible authorization model not found")
	}

	response, err := s.client.WriteAuthorizationModel(ctx).Body(ModelV1()).Execute()
	if err != nil {
		return fmt.Errorf("authz: create pinned authorization model: %w", err)
	}
	if err := s.client.SetAuthorizationModelId(response.AuthorizationModelId); err != nil {
		return err
	}
	readBack, err := s.client.ReadAuthorizationModel(ctx).Execute()
	if err != nil {
		return fmt.Errorf("authz: read back authorization model: %w", err)
	}
	if readBack.AuthorizationModel == nil {
		return fmt.Errorf("authz: created model %q was not returned", response.AuthorizationModelId)
	}
	actual, err := modelContentDigest(requestFromAuthorizationModel(*readBack.AuthorizationModel))
	if err != nil {
		return err
	}
	if actual != expected {
		return fmt.Errorf("authz: unexpected model drift after create: got content hash %s, want %s", actual, expected)
	}
	s.modelID = response.AuthorizationModelId
	s.modelVersion = ModelV1Version
	return nil
}

// Ping checks OpenFGA reachability and selected-model compatibility without
// creating or modifying a model.
func (s *OpenFGAStore) Ping(ctx context.Context) error {
	if s.modelID == "" {
		return fmt.Errorf("authz: no authorization model selected")
	}
	response, err := s.client.ReadAuthorizationModel(ctx).Execute()
	if err != nil {
		return fmt.Errorf("authz: readiness read model: %w", err)
	}
	if response.AuthorizationModel == nil {
		return fmt.Errorf("authz: selected model %q is unavailable", s.modelID)
	}
	actual, err := modelContentDigest(requestFromAuthorizationModel(*response.AuthorizationModel))
	if err != nil {
		return err
	}
	expected, err := modelContentDigest(ModelV1())
	if err != nil {
		return err
	}
	if actual != expected || s.modelVersion != ModelV1Version || !strings.HasPrefix(ModelV1Version, modelVersionPrefix) {
		return fmt.Errorf("authz: selected model is incompatible with release %s", ModelV1Version)
	}
	return nil
}
