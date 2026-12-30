package iam

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/7K-Inari/inari-server/internal/authz"
)

var (
	ErrStalePlan                = errors.New("iam reviewed plan is stale")
	ErrResourceSelectionChanged = errors.New("iam resource selection changed")
	ErrSourceGenerationChanged  = errors.New("iam source generation changed")
	ErrPublicationChanged       = errors.New("iam publication changed")
	ErrPlanHash                 = errors.New("iam reviewed plan hash does not match")
	ErrPermissionDenied         = errors.New("iam permission denied")
	ErrIdempotencyConflict      = errors.New("iam idempotency key was reused for another plan")
)

// DocumentKind identifies one of the four organization-owned IAM documents.
type DocumentKind string

const (
	DocumentPolicy         DocumentKind = "Policy"
	DocumentRole           DocumentKind = "Role"
	DocumentRoleBinding    DocumentKind = "RoleBinding"
	DocumentResourcePolicy DocumentKind = "ResourcePolicy"
)

// DocumentRef identifies a document within one organization and kind.
type DocumentRef struct {
	Kind DocumentKind `json:"kind"`
	Name string       `json:"name"`
}

// PlanRequest is one atomic reviewed desired-state change.
type PlanRequest struct {
	OrgID            string        `json:"orgId"`
	ExpectedRevision *int64        `json:"expectedRevision,omitempty"`
	Bundle           Bundle        `json:"bundle"`
	Deletes          []DocumentRef `json:"deletes,omitempty"`
}

// DocumentChange describes an immutable head transition.
type DocumentChange struct {
	Document            DocumentRef       `json:"document"`
	Operation           string            `json:"operation"`
	PreviousVersion     int64             `json:"previousVersion,omitempty"`
	Version             int64             `json:"version,omitempty"`
	PreviousContentHash string            `json:"previousContentHash,omitempty"`
	ContentHash         string            `json:"contentHash,omitempty"`
	Ownership           ResourceOwnership `json:"ownership,omitempty"`
}

// DependencyImpact shows the active composition impact before and after a change.
type DependencyImpact struct {
	Document DocumentRef  `json:"document"`
	Before   []Dependency `json:"before,omitempty"`
	After    []Dependency `json:"after,omitempty"`
}

// PublicationChange describes one resource/parent publication path transition.
type PublicationChange struct {
	Resource  authz.ResourceRef    `json:"resource"`
	Parent    authz.ResourceRef    `json:"parent"`
	Operation string               `json:"operation"`
	Before    *PublicationDecision `json:"before,omitempty"`
	After     *PublicationDecision `json:"after,omitempty"`
}

// RelationshipDiffSummary bounds plan size while committing to the exact diff.
type RelationshipDiffSummary struct {
	Retract     int    `json:"retract"`
	Grant       int    `json:"grant"`
	RetractHash string `json:"retractHash"`
	GrantHash   string `json:"grantHash"`
}

// GuardrailResult records active members retaining organization and IAM administration.
type GuardrailResult struct {
	Allowed                bool     `json:"allowed"`
	RetainedAdministrators []string `json:"retainedAdministrators,omitempty"`
}

// Plan is the complete immutable input to Apply.
type Plan struct {
	OrgID                     string                  `json:"orgId"`
	ExpectedPolicySetRevision int64                   `json:"expectedPolicySetRevision"`
	Bundle                    Bundle                  `json:"bundle"`
	Deletes                   []DocumentRef           `json:"deletes,omitempty"`
	PlanHash                  string                  `json:"planHash"`
	BaseDocumentHash          string                  `json:"baseDocumentHash"`
	DocumentHash              string                  `json:"documentHash"`
	SelectorHash              string                  `json:"selectorHash"`
	SourceGenerationHash      string                  `json:"sourceGenerationHash"`
	ResourceHash              string                  `json:"resourceHash"`
	PublicationHash           string                  `json:"publicationHash"`
	SourceGenerations         map[string]string       `json:"sourceGenerations,omitempty"`
	DocumentChanges           []DocumentChange        `json:"documentChanges"`
	DependencyImpact          []DependencyImpact      `json:"dependencyImpact,omitempty"`
	PublicationChanges        []PublicationChange     `json:"publicationChanges,omitempty"`
	Relationships             RelationshipDiffSummary `json:"relationships"`
	Warnings                  []string                `json:"warnings,omitempty"`
	ApprovalRequired          bool                    `json:"approvalRequired"`
	Guardrail                 GuardrailResult         `json:"guardrail"`
}

// previewSnapshot constructs the post-apply active document set without I/O.
func previewSnapshot(request PlanRequest, before OrganizationSnapshot, ownership ResourceOwnership) (OrganizationSnapshot, error) {
	canonical, err := canonicalPlanRequest(request, before.OrgID)
	if err != nil {
		return OrganizationSnapshot{}, err
	}
	encoded, err := json.Marshal(before)
	if err != nil {
		return OrganizationSnapshot{}, err
	}
	var after OrganizationSnapshot
	if err := json.Unmarshal(encoded, &after); err != nil {
		return OrganizationSnapshot{}, err
	}
	if canonical.ExpectedRevision != nil && *canonical.ExpectedRevision != before.Revision {
		return OrganizationSnapshot{}, fmt.Errorf("%w: expected %d, current %d", ErrStalePlan, *canonical.ExpectedRevision, before.Revision)
	}
	policyIndexes := make(map[string]int, len(after.Policies))
	for index := range after.Policies {
		policyIndexes[after.Policies[index].Policy.Name] = index
	}
	for _, policy := range canonical.Bundle.Policies {
		hash, err := canonicalHash(policy)
		if err != nil {
			return OrganizationSnapshot{}, err
		}
		if index, exists := policyIndexes[policy.Name]; exists {
			stored := &after.Policies[index]
			if stored.DeletedAt != nil {
				return OrganizationSnapshot{}, fmt.Errorf("%w: Policy %s is tombstoned", ErrConflict, policy.Name)
			}
			if stored.Origin == OriginDefault {
				return OrganizationSnapshot{}, ErrDefaultReadOnly
			}
			stored.Policy = policy
			stored.ActiveVersion++
			stored.ContentHash = hash
			stored.ResolutionHash = ""
			continue
		}
		after.Policies = append(after.Policies, StoredPolicy{Policy: policy, Origin: OriginCustom, ActiveVersion: 1, ContentHash: hash})
		policyIndexes[policy.Name] = len(after.Policies) - 1
	}

	roleIndexes := make(map[string]int, len(after.Roles))
	for index := range after.Roles {
		roleIndexes[after.Roles[index].Role.Name] = index
	}
	for _, role := range canonical.Bundle.Roles {
		hash, err := canonicalHash(role)
		if err != nil {
			return OrganizationSnapshot{}, err
		}
		if index, exists := roleIndexes[role.Name]; exists {
			stored := &after.Roles[index]
			if stored.DeletedAt != nil {
				return OrganizationSnapshot{}, fmt.Errorf("%w: Role %s is tombstoned", ErrConflict, role.Name)
			}
			if stored.Origin == OriginDefault {
				return OrganizationSnapshot{}, ErrDefaultReadOnly
			}
			stored.Role = role
			stored.ActiveVersion++
			stored.ContentHash = hash
			continue
		}
		after.Roles = append(after.Roles, StoredRole{Role: role, Origin: OriginCustom, ActiveVersion: 1, ContentHash: hash})
		roleIndexes[role.Name] = len(after.Roles) - 1
	}

	bindingIndexes := make(map[string]int, len(after.RoleBindings))
	for index := range after.RoleBindings {
		bindingIndexes[after.RoleBindings[index].Binding.Name] = index
	}
	for _, binding := range canonical.Bundle.RoleBindings {
		hash, err := canonicalHash(binding)
		if err != nil {
			return OrganizationSnapshot{}, err
		}
		if index, exists := bindingIndexes[binding.Name]; exists {
			stored := &after.RoleBindings[index]
			if stored.DeletedAt != nil {
				return OrganizationSnapshot{}, fmt.Errorf("%w: RoleBinding %s is tombstoned", ErrConflict, binding.Name)
			}
			if stored.Origin == OriginDefault {
				return OrganizationSnapshot{}, ErrDefaultReadOnly
			}
			stored.Binding = binding
			stored.ActiveVersion++
			stored.ContentHash = hash
			continue
		}
		after.RoleBindings = append(after.RoleBindings, StoredRoleBinding{Binding: binding, Origin: OriginCustom, ActiveVersion: 1, Active: true, ContentHash: hash})
		bindingIndexes[binding.Name] = len(after.RoleBindings) - 1
	}

	resourceIndexes := make(map[string]int, len(after.ResourcePolicies))
	for index := range after.ResourcePolicies {
		resourceIndexes[after.ResourcePolicies[index].Policy.Name] = index
	}
	for _, policy := range canonical.Bundle.ResourcePolicies {
		hash, err := canonicalHash(policy)
		if err != nil {
			return OrganizationSnapshot{}, err
		}
		if index, exists := resourceIndexes[policy.Name]; exists {
			stored := &after.ResourcePolicies[index]
			if stored.DeletedAt != nil {
				return OrganizationSnapshot{}, fmt.Errorf("%w: ResourcePolicy %s is tombstoned", ErrConflict, policy.Name)
			}
			if stored.Origin == OriginDefault {
				return OrganizationSnapshot{}, ErrDefaultReadOnly
			}
			if stored.Ownership != ownership {
				return OrganizationSnapshot{}, fmt.Errorf("%w: ResourcePolicy %s ownership is server-controlled", ErrConflict, policy.Name)
			}
			stored.Policy = policy
			stored.ActiveVersion++
			stored.ContentHash = hash
			stored.ResolutionHash = ""
			continue
		}
		after.ResourcePolicies = append(after.ResourcePolicies, StoredResourcePolicy{Policy: policy, Ownership: ownership, Origin: OriginCustom, ActiveVersion: 1, ContentHash: hash})
		resourceIndexes[policy.Name] = len(after.ResourcePolicies) - 1
	}

	for _, ref := range canonical.Deletes {
		tombstone := deletedTime()
		switch ref.Kind {
		case DocumentPolicy:
			index, exists := policyIndexes[ref.Name]
			if !exists || after.Policies[index].DeletedAt != nil {
				return OrganizationSnapshot{}, ErrNotFound
			}
			if after.Policies[index].Origin == OriginDefault {
				return OrganizationSnapshot{}, ErrDefaultReadOnly
			}
			after.Policies[index].DeletedAt = tombstone
		case DocumentRole:
			index, exists := roleIndexes[ref.Name]
			if !exists || after.Roles[index].DeletedAt != nil {
				return OrganizationSnapshot{}, ErrNotFound
			}
			if after.Roles[index].Origin == OriginDefault {
				return OrganizationSnapshot{}, ErrDefaultReadOnly
			}
			after.Roles[index].DeletedAt = tombstone
		case DocumentRoleBinding:
			index, exists := bindingIndexes[ref.Name]
			if !exists || after.RoleBindings[index].DeletedAt != nil {
				return OrganizationSnapshot{}, ErrNotFound
			}
			if after.RoleBindings[index].Origin == OriginDefault {
				return OrganizationSnapshot{}, ErrDefaultReadOnly
			}
			after.RoleBindings[index].DeletedAt = tombstone
			after.RoleBindings[index].Active = false
		case DocumentResourcePolicy:
			index, exists := resourceIndexes[ref.Name]
			if !exists || after.ResourcePolicies[index].DeletedAt != nil {
				return OrganizationSnapshot{}, ErrNotFound
			}
			if after.ResourcePolicies[index].Origin == OriginDefault {
				return OrganizationSnapshot{}, ErrDefaultReadOnly
			}
			if after.ResourcePolicies[index].Ownership != ownership {
				return OrganizationSnapshot{}, fmt.Errorf("%w: ResourcePolicy %s requires its server-controlled ownership path", ErrConflict, ref.Name)
			}
			after.ResourcePolicies[index].DeletedAt = tombstone
		}
	}
	if err := validatePreviewReferences(after); err != nil {
		return OrganizationSnapshot{}, err
	}

	sort.Slice(after.Policies, func(i, j int) bool { return after.Policies[i].Policy.Name < after.Policies[j].Policy.Name })
	sort.Slice(after.Roles, func(i, j int) bool { return after.Roles[i].Role.Name < after.Roles[j].Role.Name })
	sort.Slice(after.RoleBindings, func(i, j int) bool { return after.RoleBindings[i].Binding.Name < after.RoleBindings[j].Binding.Name })
	sort.Slice(after.ResourcePolicies, func(i, j int) bool {
		return after.ResourcePolicies[i].Policy.Name < after.ResourcePolicies[j].Policy.Name
	})
	return after, nil
}

func canonicalPlanRequest(request PlanRequest, orgID string) (PlanRequest, error) {
	if request.OrgID != orgID {
		return PlanRequest{}, &ValidationError{Field: "orgId", Code: "cross_organization", Message: "plan and snapshot organizations must match"}
	}
	if _, err := organizationToken(orgID); err != nil {
		return PlanRequest{}, err
	}
	total := len(request.Deletes)
	if bundleSize(request.Bundle) > 0 {
		bundleOrg, err := prepareBundle(&request.Bundle)
		if err != nil {
			return PlanRequest{}, err
		}
		if bundleOrg != orgID {
			return PlanRequest{}, &ValidationError{Field: "orgId", Code: "cross_organization", Message: "bundle cannot cross organizations"}
		}
		total += bundleSize(request.Bundle)
	}
	if total == 0 {
		return PlanRequest{}, &ValidationError{Field: "plan", Code: "required", Message: "plan must contain at least one upsert or delete"}
	}
	operations := make(map[string]struct{}, total)
	for _, ref := range request.Deletes {
		if err := validateDocumentRef(ref); err != nil {
			return PlanRequest{}, err
		}
		key := string(ref.Kind) + "\x00" + ref.Name
		if _, duplicate := operations[key]; duplicate {
			return PlanRequest{}, fmt.Errorf("%w: duplicate delete %s %s", ErrConflict, ref.Kind, ref.Name)
		}
		operations[key] = struct{}{}
	}
	for _, ref := range bundleDocumentRefs(request.Bundle) {
		key := string(ref.Kind) + "\x00" + ref.Name
		if _, duplicate := operations[key]; duplicate {
			return PlanRequest{}, fmt.Errorf("%w: document cannot be upserted and deleted in one plan: %s %s", ErrConflict, ref.Kind, ref.Name)
		}
		operations[key] = struct{}{}
	}
	sort.Slice(request.Deletes, func(i, j int) bool {
		if request.Deletes[i].Kind != request.Deletes[j].Kind {
			return request.Deletes[i].Kind < request.Deletes[j].Kind
		}
		return request.Deletes[i].Name < request.Deletes[j].Name
	})
	return request, nil
}

func bundleSize(bundle Bundle) int {
	return len(bundle.Policies) + len(bundle.Roles) + len(bundle.RoleBindings) + len(bundle.ResourcePolicies)
}

func bundleDocumentRefs(bundle Bundle) []DocumentRef {
	refs := make([]DocumentRef, 0, bundleSize(bundle))
	for _, document := range bundle.Policies {
		refs = append(refs, DocumentRef{Kind: DocumentPolicy, Name: document.Name})
	}
	for _, document := range bundle.Roles {
		refs = append(refs, DocumentRef{Kind: DocumentRole, Name: document.Name})
	}
	for _, document := range bundle.RoleBindings {
		refs = append(refs, DocumentRef{Kind: DocumentRoleBinding, Name: document.Name})
	}
	for _, document := range bundle.ResourcePolicies {
		refs = append(refs, DocumentRef{Kind: DocumentResourcePolicy, Name: document.Name})
	}
	return refs
}

func validatePreviewReferences(snapshot OrganizationSnapshot) error {
	policies := make(map[string]StoredPolicy, len(snapshot.Policies))
	for _, stored := range snapshot.Policies {
		policies[stored.Policy.Name] = stored
	}
	roles := make(map[string]StoredRole, len(snapshot.Roles))
	for _, stored := range snapshot.Roles {
		roles[stored.Role.Name] = stored
	}
	for _, role := range snapshot.Roles {
		if role.DeletedAt != nil {
			continue
		}
		for _, ref := range role.Role.PolicyRefs {
			policy, exists := policies[ref]
			if !exists {
				return fmt.Errorf("%w: Role %s references missing Policy %s", ErrInvalidReference, role.Role.Name, ref)
			}
			if policy.DeletedAt != nil {
				return fmt.Errorf("%w: Role %s references Policy %s deleted in this plan", ErrConflict, role.Role.Name, ref)
			}
		}
	}
	for _, binding := range snapshot.RoleBindings {
		if binding.DeletedAt != nil || !binding.Active {
			continue
		}
		role, exists := roles[binding.Binding.RoleRef]
		if !exists {
			return fmt.Errorf("%w: RoleBinding %s references missing Role %s", ErrInvalidReference, binding.Binding.Name, binding.Binding.RoleRef)
		}
		if role.DeletedAt != nil {
			return fmt.Errorf("%w: RoleBinding %s references Role %s deleted in this plan", ErrConflict, binding.Binding.Name, binding.Binding.RoleRef)
		}
	}
	return nil
}

func deletedTime() *time.Time {
	now := time.Unix(1, 0).UTC()
	return &now
}

// makePlan deterministically commits to the reviewed before/after compilations.
func makePlan(request PlanRequest, beforeSnapshot, proposedSnapshot OrganizationSnapshot, before, after Compilation, guard GuardrailResult) (Plan, error) {
	return Plan{}, errors.New("iam plan construction is not implemented")
}

func validateDocumentRef(ref DocumentRef) error {
	if !validDocumentName(ref.Name) {
		return &ValidationError{Field: "deletes.name", Code: "invalid_name", Message: "document name must be a DNS-1123 label"}
	}
	switch ref.Kind {
	case DocumentPolicy, DocumentRole, DocumentRoleBinding, DocumentResourcePolicy:
		return nil
	default:
		return &ValidationError{Field: "deletes.kind", Code: "invalid_kind", Message: fmt.Sprintf("unsupported document kind %q", ref.Kind)}
	}
}
