package iam

import (
	"fmt"
	"sort"
	"strings"
)

type selectionMode string

const (
	selectionExact     selectionMode = "exact"
	selectionWholeType selectionMode = "whole_type"
	selectionTyped     selectionMode = "typed"
)

type statementSelection struct {
	Mode         selectionMode
	ResourceType string
	Resources    []IRN
	Selector     *ResourceSelector
}

func classifyStatementSelection(orgID string, resources []string, selector *ResourceSelector) (statementSelection, error) {
	var errs ValidationErrors
	kind, valid := validateSelection(orgID, resources, selector, "statement", &errs)
	if err := errs.result(); err != nil {
		return statementSelection{}, err
	}
	if !valid {
		return statementSelection{}, &ValidationError{Field: "statement", Code: "invalid_selection", Message: "resource selection is invalid"}
	}
	selection := statementSelection{Mode: selectionExact, ResourceType: kind}
	if selector != nil {
		selection.Mode = selectionTyped
		copy := *selector
		if selector.CapabilityRef != nil {
			capability := *selector.CapabilityRef
			copy.CapabilityRef = &capability
		}
		selection.Selector = &copy
		return selection, nil
	}
	whole := true
	for _, value := range resources {
		irn, err := ParseIRN(value)
		if err != nil {
			return statementSelection{}, err
		}
		if err := irn.ValidateForOrg(orgID); err != nil {
			return statementSelection{}, err
		}
		whole = whole && irn.WholeType
		selection.Resources = append(selection.Resources, irn)
	}
	if whole {
		selection.Mode = selectionWholeType
	}
	sort.Slice(selection.Resources, func(i, j int) bool { return selection.Resources[i].String() < selection.Resources[j].String() })
	return selection, nil
}

func resolutionForSelection(orgID string, selection statementSelection, resources []ResourceAttestation) (Resolution, error) {
	organization, err := organizationToken(orgID)
	if err != nil {
		return Resolution{}, err
	}
	byIRN := make(map[string]ResolvedResource, len(resources))
	generations := map[string]string{}
	for _, attestation := range resources {
		resource := attestation.Resource
		irn, err := ParseIRN(resource.IRN)
		if err != nil || irn.WholeType || irn.ResourceType != selection.ResourceType || irn.Organization != organization ||
			resource.ResourceType != irn.ResourceType || resource.ResourceID != irn.ResourceID || resource.Organization != organization {
			return Resolution{}, fmt.Errorf("%w: non-canonical, cross-org, or wrong-kind resource attestation", ErrResourceResolution)
		}
		if attestation.Ownership != OwnershipOrganization && attestation.Ownership != OwnershipPlatform {
			return Resolution{}, fmt.Errorf("%w: resource ownership is not attested", ErrResourceResolution)
		}
		canonical := irn.String()
		if resource.IRN != canonical {
			return Resolution{}, fmt.Errorf("%w: resource IRN is not canonical", ErrResourceResolution)
		}
		if attestation.StoredID == "" || canonicalStoredResourceID(selection.ResourceType, attestation.StoredID) != resource.ResourceID {
			return Resolution{}, fmt.Errorf("%w: stable and canonical resource identities do not match", ErrResourceResolution)
		}
		if _, duplicate := byIRN[canonical]; duplicate {
			return Resolution{}, fmt.Errorf("%w: duplicate resource %s", ErrResourceResolution, canonical)
		}
		byIRN[canonical] = resource
		if resource.SourceGeneration != "" {
			if attestation.StoredID == "" {
				return Resolution{}, fmt.Errorf("%w: source generation has no stable resource ID", ErrResourceResolution)
			}
			generations[attestation.StoredID] = resource.SourceGeneration
		}
	}
	resolved := make([]ResolvedResource, 0, len(byIRN))
	for _, resource := range byIRN {
		resolved = append(resolved, resource)
	}
	sort.Slice(resolved, func(i, j int) bool { return resolved[i].IRN < resolved[j].IRN })
	preimage := struct {
		Version           string             `json:"version"`
		OrgID             string             `json:"orgId"`
		Selection         statementSelection `json:"selection"`
		Resources         []ResolvedResource `json:"resources"`
		SourceGenerations map[string]string  `json:"sourceGenerations"`
	}{Version: "iam-selection-v1", OrgID: orgID, Selection: selection, Resources: resolved, SourceGenerations: generations}
	hash, err := canonicalHash(preimage)
	if err != nil {
		return Resolution{}, err
	}
	return Resolution{Resources: resolved, SelectionHash: hash, SourceGenerations: generations}, nil
}

func canonicalStoredResourceID(kind, storedID string) string {
	switch kind {
	case "catalog_item", "template":
		return strings.ReplaceAll(storedID, ":", "/")
	case "cluster":
		return strings.TrimPrefix(storedID, "cluster:")
	case "resource_target":
		return strings.TrimPrefix(storedID, "resource_target:")
	case "cloud_account":
		return strings.TrimPrefix(storedID, "cloudaccount:")
	case "policy_pack":
		return strings.TrimPrefix(storedID, "policypack:")
	case "cluster_set":
		return strings.TrimPrefix(storedID, "clusterset:")
	case "tenant_zone":
		return strings.TrimPrefix(storedID, "zone:")
	case "extension":
		return strings.TrimPrefix(storedID, "extension:")
	case "rollout":
		return strings.TrimPrefix(storedID, "rollout:")
	case "drift_event":
		return strings.TrimPrefix(storedID, "drift:")
	case "notification_endpoint":
		return strings.TrimPrefix(storedID, "nep:")
	case "secret_store":
		return strings.TrimPrefix(storedID, "secretstore:")
	case "scaffold_run":
		if !strings.HasPrefix(storedID, "run:") {
			return ""
		}
		trimmed := strings.TrimPrefix(storedID, "run:")
		if strings.HasPrefix(trimmed, "run:") || !validCanonicalID(trimmed, true) {
			return ""
		}
		return trimmed
	default:
		return storedID
	}
}
