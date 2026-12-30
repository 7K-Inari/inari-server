package iam

import (
	"fmt"
	"reflect"
	"sort"

	"github.com/7K-Inari/inari-server/internal/authz"
)

// PublicationProvenance identifies one ResourcePolicy statement contribution.
type PublicationProvenance struct {
	ResourcePolicy        string `json:"resourcePolicy"`
	ResourcePolicyVersion int64  `json:"resourcePolicyVersion"`
	Sid                   string `json:"sid"`
	Effect                Effect `json:"effect"`
	Action                string `json:"action"`
}

// PublicationLayerDecision retains one ownership layer's allow/deny evidence.
type PublicationLayerDecision struct {
	Allows []PublicationProvenance `json:"allows,omitempty"`
	Denies []PublicationProvenance `json:"denies,omitempty"`
}

// PublicationDecision explains one resource and one independent publication path.
type PublicationDecision struct {
	Resource     authz.ResourceRef        `json:"resource"`
	Parent       authz.ResourceRef        `json:"parent"`
	Ownership    ResourceOwnership        `json:"ownership"`
	Published    bool                     `json:"published"`
	Organization PublicationLayerDecision `json:"organization"`
	Platform     PublicationLayerDecision `json:"platform"`
	Edge         *authz.Tuple             `json:"edge,omitempty"`
}

type publicationKey struct {
	resource authz.ResourceRef
	parent   authz.ResourceRef
}

func (b *compilationBuilder) compilePublications() error {
	policies := map[string]StoredResourcePolicy{}
	for _, stored := range b.input.Snapshot.ResourcePolicies {
		if stored.DeletedAt != nil {
			continue
		}
		if stored.Policy.OrgID != b.input.Snapshot.OrgID || stored.ActiveVersion <= 0 ||
			stored.Ownership != OwnershipOrganization && stored.Ownership != OwnershipPlatform {
			return fmt.Errorf("%w: ResourcePolicy %s has invalid organization, ownership, or version", ErrInvalidCompilation, stored.Policy.Name)
		}
		if err := ValidateResourcePolicy(stored.Policy); err != nil {
			return err
		}
		if _, duplicate := policies[stored.Policy.Name]; duplicate {
			return fmt.Errorf("%w: duplicate active ResourcePolicy %s", ErrInvalidCompilation, stored.Policy.Name)
		}
		policies[stored.Policy.Name] = stored
	}
	names := make([]string, 0, len(policies))
	for name := range policies {
		names = append(names, name)
	}
	sort.Strings(names)
	registry := authz.CanonicalActionRegistry()
	for _, name := range names {
		stored := policies[name]
		statements := append([]ResourcePolicyStatement(nil), stored.Policy.Statements...)
		sort.Slice(statements, func(i, j int) bool { return statements[i].Sid < statements[j].Sid })
		for _, statement := range statements {
			if err := b.compilePublicationStatement(registry, stored, statement); err != nil {
				return err
			}
		}
	}
	for _, decision := range b.publications {
		sortPublicationLayer(&decision.Organization)
		sortPublicationLayer(&decision.Platform)
		organizationAllowed := len(decision.Organization.Allows) > 0 && len(decision.Organization.Denies) == 0
		platformAllowed := len(decision.Platform.Allows) > 0 && len(decision.Platform.Denies) == 0
		switch decision.Ownership {
		case OwnershipOrganization:
			decision.Published = organizationAllowed
		case OwnershipPlatform:
			decision.Published = organizationAllowed && platformAllowed
		default:
			return fmt.Errorf("%w: resource publication ownership is unattested", ErrInvalidCompilation)
		}
		if !decision.Published {
			continue
		}
		tuple, err := (authz.PublicationEdge{Resource: decision.Resource, Parent: decision.Parent}).Tuple()
		if err != nil {
			return err
		}
		if err := b.addTuple(tuple); err != nil {
			return err
		}
		decision.Edge = &tuple
	}
	return nil
}

func (b *compilationBuilder) compilePublicationStatement(registry authz.Registry, stored StoredResourcePolicy, statement ResourcePolicyStatement) error {
	key := publicationResolutionKey(stored.Policy.Name, statement.Sid)
	resolved, ok := b.input.PublicationResolutions[key]
	if !ok {
		return fmt.Errorf("%w: missing resolution for %s", ErrInvalidCompilation, key)
	}
	selection, err := classifyStatementSelection(stored.Policy.OrgID, statement.Resources, statement.ResourceSelector)
	if err != nil {
		return err
	}
	canonical, err := resolutionForSelection(stored.Policy.OrgID, selection, resolved.Attestations)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(canonical, resolved.Resolution) {
		return fmt.Errorf("%w: publication resolution attestation mismatch for %s", ErrInvalidCompilation, key)
	}
	if err := validateResolution(stored.Policy.OrgID, statement.Resources, statement.ResourceSelector, resolved.Resolution); err != nil {
		return err
	}
	if err := b.recordResolution(key, selection, resolved); err != nil {
		return err
	}
	actions, err := registry.ExpandActions(statement.Action, selection.ResourceType, authz.ActionClassPublication)
	if err != nil {
		return err
	}
	parents, err := b.publicationParents(stored.Policy.OrgID, statement.ClusterIDs, resolved.Clusters)
	if err != nil {
		return err
	}
	for _, attestation := range resolved.Attestations {
		if attestation.Ownership == OwnershipOrganization && stored.Ownership == OwnershipPlatform {
			continue
		}
		irn, err := ParseIRN(attestation.Resource.IRN)
		if err != nil {
			return err
		}
		resource, err := irn.ResourceRef(stored.Policy.OrgID)
		if err != nil {
			return err
		}
		for _, parent := range parents {
			decision, err := b.publicationDecision(resource, parent, attestation.Ownership)
			if err != nil {
				return err
			}
			for _, action := range actions {
				provenance := PublicationProvenance{
					ResourcePolicy: stored.Policy.Name, ResourcePolicyVersion: stored.ActiveVersion,
					Sid: statement.Sid, Effect: statement.Effect, Action: action,
				}
				layer := &decision.Organization
				if stored.Ownership == OwnershipPlatform {
					layer = &decision.Platform
				}
				if statement.Effect == EffectDeny {
					layer.Denies = append(layer.Denies, provenance)
				} else {
					layer.Allows = append(layer.Allows, provenance)
				}
				if err := b.addWork(1); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (b *compilationBuilder) publicationParents(orgID string, clusterIDs []string, attestations []ResourceAttestation) ([]authz.ResourceRef, error) {
	organization, err := organizationToken(orgID)
	if err != nil {
		return nil, err
	}
	if len(clusterIDs) == 0 {
		if len(attestations) != 0 {
			return nil, fmt.Errorf("%w: organization-wide publication has unexpected cluster attestations", ErrInvalidCompilation)
		}
		return []authz.ResourceRef{{OrgID: authz.OrgID(orgID), Kind: "organization", ID: organization}}, nil
	}
	byID := map[string]ResourceAttestation{}
	irns := map[string]IRN{}
	for _, attestation := range attestations {
		if attestation.Resource.ResourceType != "cluster" || attestation.Ownership != OwnershipOrganization || attestation.Parent == nil ||
			attestation.Parent.Kind != "organization" || attestation.Parent.ID != organization || attestation.Parent.OrgID != authz.OrgID(orgID) {
			return nil, fmt.Errorf("%w: invalid publication cluster attestation", ErrInvalidCompilation)
		}
		irn, err := ParseIRN(attestation.Resource.IRN)
		if err != nil || irn.WholeType || irn.ResourceType != "cluster" {
			return nil, fmt.Errorf("%w: invalid publication cluster IRN", ErrInvalidCompilation)
		}
		selection := statementSelection{Mode: selectionExact, ResourceType: "cluster", Resources: []IRN{irn}}
		if _, err := resolutionForSelection(orgID, selection, []ResourceAttestation{attestation}); err != nil {
			return nil, fmt.Errorf("%w: invalid publication cluster identity: %v", ErrInvalidCompilation, err)
		}
		if attestation.ClusterID != "" && attestation.ClusterID != irn.ResourceID {
			return nil, fmt.Errorf("%w: publication cluster %s has mismatched cluster attestation %s", ErrInvalidCompilation, irn.ResourceID, attestation.ClusterID)
		}
		if _, duplicate := byID[attestation.Resource.ResourceID]; duplicate {
			return nil, fmt.Errorf("%w: duplicate publication cluster %s", ErrInvalidCompilation, attestation.Resource.ResourceID)
		}
		byID[attestation.Resource.ResourceID] = attestation
		irns[attestation.Resource.ResourceID] = irn
		if err := b.recordAttestation(attestation); err != nil {
			return nil, err
		}
	}
	ids := append([]string(nil), clusterIDs...)
	sort.Strings(ids)
	parents := make([]authz.ResourceRef, 0, len(ids))
	for _, id := range ids {
		irn, ok := irns[id]
		if !ok {
			return nil, fmt.Errorf("%w: publication cluster %s is not attested", ErrInvalidCompilation, id)
		}
		parent, err := irn.ResourceRef(orgID)
		if err != nil {
			return nil, err
		}
		parents = append(parents, parent)
	}
	return parents, nil
}

func (b *compilationBuilder) publicationDecision(resource, parent authz.ResourceRef, ownership ResourceOwnership) (*PublicationDecision, error) {
	key := publicationKey{resource: resource, parent: parent}
	if decision, ok := b.publications[key]; ok {
		return decision, nil
	}
	if len(b.publications) >= b.compiler.limits.MaxRelationships {
		return nil, fmt.Errorf("%w: publication decisions exceed %d", ErrCompilerLimit, b.compiler.limits.MaxRelationships)
	}
	decision := &PublicationDecision{Resource: resource, Parent: parent, Ownership: ownership}
	b.publications[key] = decision
	return decision, nil
}

func sortPublicationLayer(layer *PublicationLayerDecision) {
	sort.Slice(layer.Allows, func(i, j int) bool { return publicationProvenanceLess(layer.Allows[i], layer.Allows[j]) })
	sort.Slice(layer.Denies, func(i, j int) bool { return publicationProvenanceLess(layer.Denies[i], layer.Denies[j]) })
}

func publicationProvenanceLess(a, b PublicationProvenance) bool {
	if a.ResourcePolicy != b.ResourcePolicy {
		return a.ResourcePolicy < b.ResourcePolicy
	}
	if a.Sid != b.Sid {
		return a.Sid < b.Sid
	}
	return a.Action < b.Action
}
