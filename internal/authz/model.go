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

// ModelV2Version pins the reviewed Phase 0 canonical model content.
const ModelV2Version = "v2-sha256-c8581e6986a90e041e9e88da47a5a6a45fafbd8f348d4ca73726002e903e2027"

const modelVersionPrefix = "v1-sha256-"

const modelV2VersionPrefix = "v2-sha256-"

type authorizationModelRelease struct {
	version  string
	prefix   string
	validate func() error
	model    func() (client.ClientWriteAuthorizationModelRequest, error)
}

var (
	releaseModelV1 = authorizationModelRelease{
		version: ModelV1Version, prefix: modelVersionPrefix, validate: ValidateModelV1Release,
		model: func() (client.ClientWriteAuthorizationModelRequest, error) { return ModelV1(), nil },
	}
	releaseModelV2 = authorizationModelRelease{
		version: ModelV2Version, prefix: modelV2VersionPrefix, validate: ValidateModelV2Release, model: ModelV2,
	}
)

func authorizationModelReleaseForVersion(version string) (authorizationModelRelease, error) {
	switch version {
	case ModelV1Version:
		return releaseModelV1, nil
	case ModelV2Version:
		return releaseModelV2, nil
	default:
		return authorizationModelRelease{}, fmt.Errorf("authz: unknown authorization model release %q", version)
	}
}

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
	return marshalModelExport(ModelV1(), ModelV1Version)
}

// ModelV2 returns the isolated Phase 0 canonical model. It is not selected by
// the production OpenFGAStore startup path.
func ModelV2() (client.ClientWriteAuthorizationModelRequest, error) {
	return generateModelV2(CanonicalActionRegistry())
}

type modelV2Requirement struct {
	direct bool
}

type modelV2Builder struct {
	resources    map[string]ResourceSpec
	requirements map[string]map[string]modelV2Requirement
}

func generateModelV2(registry Registry) (client.ClientWriteAuthorizationModelRequest, error) {
	if err := registry.Validate(); err != nil {
		return client.ClientWriteAuthorizationModelRequest{}, fmt.Errorf("authz: generate V2 model: %w", err)
	}
	builder := modelV2Builder{
		resources:    make(map[string]ResourceSpec),
		requirements: make(map[string]map[string]modelV2Requirement),
	}
	for _, resource := range registry.Resources() {
		builder.resources[resource.Kind] = resource
	}
	for _, action := range registry.Actions() {
		if action.Class != ActionClassIdentity {
			continue
		}
		for _, resourceKind := range action.Resources {
			builder.require(resourceKind, action, true)
		}
		// Every identity action is directly writable on the organization root so
		// W3 can compile whole-type grants, even when the organization itself is
		// not a valid PEP target for that action.
		builder.require(TypeOrganization, action, true)
	}

	types := []openfga.TypeDefinition{
		{Type: "user"},
		builder.teamDefinition(),
		builder.platformDefinition(),
	}
	seenTypes := map[string]bool{"user": true, TypeTeam: true, TypePlatform: true}
	for _, resource := range registry.Resources() {
		if seenTypes[resource.OpenFGAType] {
			continue
		}
		seenTypes[resource.OpenFGAType] = true
		types = append(types, builder.resourceDefinition(resource.OpenFGAType))
	}
	sort.Slice(types, func(i, j int) bool { return types[i].Type < types[j].Type })
	return client.ClientWriteAuthorizationModelRequest{SchemaVersion: "1.1", TypeDefinitions: types}, nil
}

func (b modelV2Builder) require(resourceKind string, action ActionSpec, direct bool) {
	resource := b.resources[resourceKind]
	requirements := b.requirements[resource.OpenFGAType]
	if requirements == nil {
		requirements = make(map[string]modelV2Requirement)
		b.requirements[resource.OpenFGAType] = requirements
	}
	requirement := requirements[action.ID]
	requirement.direct = requirement.direct || direct
	requirements[action.ID] = requirement
	for _, parent := range resource.Parents {
		// An intermediate parent accepts direct grants only when the action is
		// explicitly applicable to it; otherwise it is a forwarding carrier.
		b.require(parent.Kind, action, actionAppliesTo(action, parent.Kind))
	}
}

func (b modelV2Builder) resourceDefinition(objectType string) openfga.TypeDefinition {
	relations := map[string]openfga.Userset{}
	metadata := map[string]openfga.RelationMetadata{}
	parents := b.parentTypes(objectType)
	if len(parents) > 0 {
		relations[RelationParent] = modelV2Direct()
		references := make([]openfga.RelationReference, 0, len(parents))
		for _, parent := range parents {
			references = append(references, openfga.RelationReference{Type: parent})
		}
		metadata[RelationParent] = openfga.RelationMetadata{DirectlyRelatedUserTypes: &references}
	}

	requirements := b.requirements[objectType]
	actionIDs := make([]string, 0, len(requirements))
	for actionID := range requirements {
		actionIDs = append(actionIDs, actionID)
	}
	sort.Strings(actionIDs)
	identityReferences := []openfga.RelationReference{
		{Type: TypeTeam, Relation: openfga.PtrString(RelationMember)},
		{Type: "user"},
	}
	for _, actionID := range actionIDs {
		requirement := requirements[actionID]
		relation := relationNameForAction(actionID)
		allowName := "allow_" + relation
		denyName := "deny_" + relation
		for _, item := range []struct {
			name string
		}{
			{name: allowName},
			{name: denyName},
		} {
			var userset openfga.Userset
			switch {
			case requirement.direct && len(parents) > 0:
				userset = modelV2Union(modelV2Direct(), modelV2FromParent(item.name))
			case requirement.direct:
				userset = modelV2Direct()
			default:
				userset = modelV2FromParent(item.name)
			}
			relations[item.name] = userset
			if requirement.direct {
				references := append([]openfga.RelationReference(nil), identityReferences...)
				metadata[item.name] = openfga.RelationMetadata{DirectlyRelatedUserTypes: &references}
			}
		}
		relations[relation] = modelV2Difference(modelV2Computed(allowName), modelV2Computed(denyName))
	}
	definition := openfga.TypeDefinition{Type: objectType, Relations: &relations}
	if len(metadata) > 0 {
		definition.Metadata = &openfga.Metadata{Relations: &metadata}
	}
	return definition
}

func (b modelV2Builder) parentTypes(objectType string) []string {
	seen := map[string]struct{}{}
	for _, resource := range b.resources {
		if resource.OpenFGAType != objectType {
			continue
		}
		for _, parent := range resource.Parents {
			parentType := b.resources[parent.Kind].OpenFGAType
			seen[parentType] = struct{}{}
		}
	}
	parents := make([]string, 0, len(seen))
	for parent := range seen {
		parents = append(parents, parent)
	}
	sort.Strings(parents)
	return parents
}

func (b modelV2Builder) teamDefinition() openfga.TypeDefinition {
	relations := map[string]openfga.Userset{RelationMember: modelV2Direct()}
	references := []openfga.RelationReference{{Type: "user"}}
	metadata := map[string]openfga.RelationMetadata{RelationMember: {DirectlyRelatedUserTypes: &references}}
	return openfga.TypeDefinition{Type: TypeTeam, Relations: &relations, Metadata: &openfga.Metadata{Relations: &metadata}}
}

func (b modelV2Builder) platformDefinition() openfga.TypeDefinition {
	relations := map[string]openfga.Userset{
		RelationSuperuser:  modelV2Direct(),
		RelationOrgCreator: modelV2Union(modelV2Direct(), modelV2Computed(RelationSuperuser)),
	}
	references := []openfga.RelationReference{{Type: "user"}}
	metadata := map[string]openfga.RelationMetadata{
		RelationSuperuser:  {DirectlyRelatedUserTypes: &references},
		RelationOrgCreator: {DirectlyRelatedUserTypes: &references},
	}
	return openfga.TypeDefinition{Type: TypePlatform, Relations: &relations, Metadata: &openfga.Metadata{Relations: &metadata}}
}

func modelV2Direct() openfga.Userset {
	return openfga.Userset{This: ptr(map[string]any{})}
}

func modelV2Computed(relation string) openfga.Userset {
	return openfga.Userset{ComputedUserset: &openfga.ObjectRelation{Relation: openfga.PtrString(relation)}}
}

func modelV2Union(children ...openfga.Userset) openfga.Userset {
	return openfga.Userset{Union: &openfga.Usersets{Child: children}}
}

func modelV2FromParent(relation string) openfga.Userset {
	return openfga.Userset{TupleToUserset: &openfga.TupleToUserset{
		Tupleset:        openfga.ObjectRelation{Relation: openfga.PtrString(RelationParent)},
		ComputedUserset: openfga.ObjectRelation{Relation: openfga.PtrString(relation)},
	}}
}

func modelV2Difference(base, subtract openfga.Userset) openfga.Userset {
	return openfga.Userset{Difference: &openfga.Difference{Base: base, Subtract: subtract}}
}

// ValidateModelV2Release rejects V2 content that differs from its reviewed pin.
func ValidateModelV2Release() error {
	model, err := ModelV2()
	if err != nil {
		return err
	}
	digest, err := modelContentDigest(model)
	if err != nil {
		return err
	}
	if ModelV2Version != "v2-sha256-"+digest {
		return fmt.Errorf("authz: model V2 release drift: pinned %q does not match canonical content %q", ModelV2Version, "v2-sha256-"+digest)
	}
	return nil
}

// MarshalModelV2Export renders the deterministic V2 feasibility artifact.
func MarshalModelV2Export() ([]byte, error) {
	model, err := ModelV2()
	if err != nil {
		return nil, err
	}
	return marshalModelExport(model, ModelV2Version)
}

func marshalModelExport(model client.ClientWriteAuthorizationModelRequest, version string) ([]byte, error) {
	model = canonicalModel(model)
	digest, err := modelContentDigest(model)
	if err != nil {
		return nil, err
	}
	encoded, err := json.MarshalIndent(ModelExport{Version: version, SHA256: digest, Model: model}, "", "  ")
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
	release, err := authorizationModelReleaseForVersion(s.modelVersion)
	if err != nil {
		return err
	}
	if err := release.validate(); err != nil {
		return err
	}
	model, err := release.model()
	if err != nil {
		return err
	}
	expected, err := modelContentDigest(model)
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
		s.modelVersion = release.version
		return s.client.SetAuthorizationModelId(s.modelID)
	}
	if !create {
		return fmt.Errorf("authz: compatible authorization model not found")
	}

	response, err := s.client.WriteAuthorizationModel(ctx).Body(model).Execute()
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
	s.modelVersion = release.version
	return nil
}

// Ping checks OpenFGA reachability and selected-model compatibility without
// creating or modifying a model.
func (s *OpenFGAStore) Ping(ctx context.Context) error {
	if s.modelID == "" {
		return fmt.Errorf("authz: no authorization model selected")
	}
	release, err := authorizationModelReleaseForVersion(s.modelVersion)
	if err != nil {
		return err
	}
	if err := release.validate(); err != nil {
		return err
	}
	model, err := release.model()
	if err != nil {
		return err
	}
	expected, err := modelContentDigest(model)
	if err != nil {
		return err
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
	if actual != expected || !strings.HasPrefix(release.version, release.prefix) {
		return fmt.Errorf("authz: selected model is incompatible with release %s", release.version)
	}
	return nil
}
