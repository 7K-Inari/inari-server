package authz

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// ActionClass separates identity PEP actions from compiler-only publication actions.
type ActionClass string

const (
	ActionClassIdentity    ActionClass = "identity"
	ActionClassPublication ActionClass = "publication"
)

// SelectorValueKind identifies the allowlisted value shape for a selector field.
type SelectorValueKind string

const (
	SelectorValueString        SelectorValueKind = "string"
	SelectorValueEnum          SelectorValueKind = "enum"
	SelectorValueCapabilityRef SelectorValueKind = "capability_ref"
)

// SelectorCapability describes one typed selector field supported by a resource.
type SelectorCapability struct {
	Field  string
	Kind   SelectorValueKind
	Values []string
}

// ParentEdgePurpose distinguishes structural parents from ResourcePolicy publication.
type ParentEdgePurpose string

const (
	ParentEdgeStructural  ParentEdgePurpose = "structural"
	ParentEdgePublication ParentEdgePurpose = "publication"
)

// ParentSpec declares a server-reviewed parent edge.
type ParentSpec struct {
	Kind    string
	Purpose ParentEdgePurpose
}

// ResourceSpec describes a logical resource and its canonical OpenFGA mapping.
type ResourceSpec struct {
	Kind        string
	OpenFGAType string
	Parents     []ParentSpec
	WholeType   bool
	Selectors   []SelectorCapability
}

// ActionSpec is one stable server-owned action.
type ActionSpec struct {
	ID          string
	DisplayName string
	Description string
	Class       ActionClass
	Resources   []string
	Sensitive   bool
	HighRisk    bool
}

// Registry is an immutable action/resource catalog. Its storage is private so
// discovery and document handlers cannot register model input.
type Registry struct {
	actions   []ActionSpec
	resources []ResourceSpec
}

var (
	actionIDPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9_]*(?:\.[a-z0-9][a-z0-9_]*)+$`)
	actionPrefixPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_]*(?:\.[a-z0-9][a-z0-9_]*)*$`)
	resourceKindPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,49}$`)
	relationPattern     = regexp.MustCompile(`^[a-z][a-z0-9_]{0,49}$`)
)

// CanonicalActionRegistry returns a deep copy of the reviewed W1 registry.
func CanonicalActionRegistry() Registry {
	registry := canonicalActionRegistry.clone()
	registry.sort()
	return registry
}

// Actions returns a sorted deep copy of all action definitions.
func (r Registry) Actions() []ActionSpec {
	actions := cloneActions(r.actions)
	sort.Slice(actions, func(i, j int) bool { return actions[i].ID < actions[j].ID })
	return actions
}

// Resources returns a sorted deep copy of all resource definitions.
func (r Registry) Resources() []ResourceSpec {
	resources := cloneResources(r.resources)
	sort.Slice(resources, func(i, j int) bool { return resources[i].Kind < resources[j].Kind })
	return resources
}

// LookupAction resolves an exact action ID.
func (r Registry) LookupAction(actionID string) (ActionSpec, bool) {
	for _, action := range r.actions {
		if action.ID == actionID {
			return cloneAction(action), true
		}
	}
	return ActionSpec{}, false
}

// LookupResource resolves an exact logical resource kind.
func (r Registry) LookupResource(kind string) (ResourceSpec, bool) {
	for _, resource := range r.resources {
		if resource.Kind == kind {
			return cloneResource(resource), true
		}
	}
	return ResourceSpec{}, false
}

// Validate verifies registry identity, applicability, relation, selector, and parent invariants.
func (r Registry) Validate() error {
	if len(r.resources) == 0 {
		return fmt.Errorf("authz: registry has no resources")
	}
	resources := make(map[string]ResourceSpec, len(r.resources))
	aliases := make(map[string]ResourceSpec, len(r.resources))
	for _, resource := range r.resources {
		if !resourceKindPattern.MatchString(resource.Kind) {
			return fmt.Errorf("authz: invalid resource kind %q", resource.Kind)
		}
		if !resourceKindPattern.MatchString(resource.OpenFGAType) {
			return fmt.Errorf("authz: resource %s has invalid OpenFGA type %q", resource.Kind, resource.OpenFGAType)
		}
		if _, exists := resources[resource.Kind]; exists {
			return fmt.Errorf("authz: duplicate resource kind %q", resource.Kind)
		}
		resources[resource.Kind] = resource
		if err := validateSelectorCapabilities(resource); err != nil {
			return err
		}
	}

	for _, resource := range r.resources {
		for _, parent := range resource.Parents {
			if parent.Kind == resource.Kind {
				return fmt.Errorf("authz: resource %s has a self-parent cycle", resource.Kind)
			}
			if parent.Purpose != ParentEdgeStructural && parent.Purpose != ParentEdgePublication {
				return fmt.Errorf("authz: resource %s has invalid parent purpose %q", resource.Kind, parent.Purpose)
			}
			if _, ok := resources[parent.Kind]; !ok {
				return fmt.Errorf("authz: resource %s has unknown parent resource %q", resource.Kind, parent.Kind)
			}
		}
		if previous, ok := aliases[resource.OpenFGAType]; ok {
			if parentSignature(previous, resources) != parentSignature(resource, resources) {
				return fmt.Errorf("authz: OpenFGA alias %q has an incompatible parent mapping", resource.OpenFGAType)
			}
		} else {
			aliases[resource.OpenFGAType] = resource
		}
	}
	if err := validateParentCycles(r.resources, resources); err != nil {
		return err
	}

	actions := make(map[string]ActionSpec, len(r.actions))
	relations := make(map[string]string)
	for _, action := range r.actions {
		if !actionIDPattern.MatchString(action.ID) {
			return fmt.Errorf("authz: invalid action ID %q", action.ID)
		}
		if action.Class != ActionClassIdentity && action.Class != ActionClassPublication {
			return fmt.Errorf("authz: action %s has invalid class %q", action.ID, action.Class)
		}
		if _, exists := actions[action.ID]; exists {
			return fmt.Errorf("authz: duplicate action ID %q", action.ID)
		}
		actions[action.ID] = action
		if len(action.Resources) == 0 {
			return fmt.Errorf("authz: action %s has no applicable resources", action.ID)
		}
		relation := relationNameForAction(action.ID)
		if action.Class == ActionClassIdentity {
			if !relationPattern.MatchString(relation) || len("allow_"+relation) > 50 || len("deny_"+relation) > 50 {
				return fmt.Errorf("authz: action %s generates invalid relation %q", action.ID, relation)
			}
			// Model generation exposes every identity action on the organization
			// root for whole-type grants. Check all three generated names there,
			// including collisions between one action's allow/deny relation and
			// another action's effective relation.
			for _, generated := range []string{relation, "allow_" + relation, "deny_" + relation} {
				key := TypeOrganization + "\x00" + generated
				if other, collision := relations[key]; collision && other != action.ID {
					return fmt.Errorf("authz: relation collision on %s: %s and %s both map to %s", TypeOrganization, other, action.ID, generated)
				}
				relations[key] = action.ID
			}
		}
		seenResources := make(map[string]struct{}, len(action.Resources))
		for _, resourceKind := range action.Resources {
			resource, ok := resources[resourceKind]
			if !ok {
				return fmt.Errorf("authz: action %s references unknown resource %q", action.ID, resourceKind)
			}
			if _, duplicate := seenResources[resourceKind]; duplicate {
				return fmt.Errorf("authz: action %s repeats resource %q", action.ID, resourceKind)
			}
			seenResources[resourceKind] = struct{}{}
			if action.Class == ActionClassPublication && !hasPublicationParent(resource) {
				return fmt.Errorf("authz: publication action %s targets resource %s without publication parents", action.ID, resourceKind)
			}
			if action.Class != ActionClassIdentity {
				continue
			}
			key := resource.OpenFGAType + "\x00" + relation
			if other, collision := relations[key]; collision && other != action.ID {
				return fmt.Errorf("authz: relation collision on %s: %s and %s both map to %s", resource.OpenFGAType, other, action.ID, relation)
			}
			relations[key] = action.ID
		}
	}
	for _, action := range r.actions {
		if action.DisplayName == "" || action.Description == "" {
			return fmt.Errorf("authz: action %s is missing display/description metadata", action.ID)
		}
	}
	for _, resource := range r.resources {
		if !hasPublicationParent(resource) {
			continue
		}
		found := false
		for _, action := range r.actions {
			if action.Class == ActionClassPublication && actionAppliesTo(action, resource.Kind) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("authz: resource %s has publication parents but no publication action", resource.Kind)
		}
	}
	return nil
}

// ExpandActions expands exact and bounded wildcard action patterns.
func (r Registry) ExpandActions(pattern, resourceKind string, class ActionClass) ([]string, error) {
	if class != ActionClassIdentity && class != ActionClassPublication {
		return nil, fmt.Errorf("authz: unknown action class %q", class)
	}
	if _, ok := r.LookupResource(resourceKind); !ok {
		return nil, fmt.Errorf("authz: unknown resource kind %q", resourceKind)
	}
	if pattern == "" {
		return nil, fmt.Errorf("authz: action pattern is empty")
	}
	if !strings.Contains(pattern, "*") {
		if !actionIDPattern.MatchString(pattern) {
			return nil, fmt.Errorf("authz: malformed action ID %q", pattern)
		}
		action, ok := r.LookupAction(pattern)
		if !ok {
			return nil, fmt.Errorf("authz: unknown action %q", pattern)
		}
		if action.Class != class {
			return nil, fmt.Errorf("authz: action %s is %s, not %s", pattern, action.Class, class)
		}
		if !actionAppliesTo(action, resourceKind) {
			return nil, fmt.Errorf("authz: action %s does not apply to %s", pattern, resourceKind)
		}
		return []string{pattern}, nil
	}
	if pattern != "*" {
		if strings.Count(pattern, "*") != 1 || !strings.HasSuffix(pattern, ".*") {
			return nil, fmt.Errorf("authz: malformed bounded wildcard %q", pattern)
		}
		prefix := strings.TrimSuffix(pattern, ".*")
		if !actionPrefixPattern.MatchString(prefix) {
			return nil, fmt.Errorf("authz: malformed bounded wildcard %q", pattern)
		}
	}

	prefix := ""
	if pattern != "*" {
		prefix = strings.TrimSuffix(pattern, ".*") + "."
	}
	var expanded []string
	for _, action := range r.actions {
		if action.Class != class || !actionAppliesTo(action, resourceKind) {
			continue
		}
		if prefix != "" && !strings.HasPrefix(action.ID, prefix) {
			continue
		}
		expanded = append(expanded, action.ID)
	}
	if len(expanded) == 0 {
		return nil, fmt.Errorf("authz: bounded wildcard %q matches no %s actions on %s", pattern, class, resourceKind)
	}
	sort.Strings(expanded)
	return expanded, nil
}

// IdentityRelation returns the effective relation for an applicable identity action.
func (r Registry) IdentityRelation(actionID, resourceKind string) (string, error) {
	action, ok := r.LookupAction(actionID)
	if !ok {
		return "", fmt.Errorf("authz: unknown action %q", actionID)
	}
	if action.Class != ActionClassIdentity {
		return "", fmt.Errorf("authz: action %s is not an identity action", actionID)
	}
	if _, ok := r.LookupResource(resourceKind); !ok {
		return "", fmt.Errorf("authz: unknown resource kind %q", resourceKind)
	}
	if !actionAppliesTo(action, resourceKind) {
		return "", fmt.Errorf("authz: action %s does not apply to %s", actionID, resourceKind)
	}
	return relationNameForAction(actionID), nil
}

// Subject is a typed same-organization user subject.
type Subject struct {
	OrgID  OrgID
	UserID string
}

// OpenFGAUser validates and renders the canonical user string.
func (s Subject) OpenFGAUser() (string, error) {
	if err := validateOrganizationID(string(s.OrgID)); err != nil {
		return "", err
	}
	if err := validateCanonicalID(s.UserID, false); err != nil {
		return "", fmt.Errorf("authz: invalid user subject: %w", err)
	}
	return "user:" + s.UserID, nil
}

// ResourceRef is a typed canonical resource, never a raw client object string.
type ResourceRef struct {
	OrgID OrgID
	Kind  string
	ID    string
}

// OpenFGAObject validates and renders the canonical object string.
func (r ResourceRef) OpenFGAObject() (string, error) {
	if err := validateOrganizationID(string(r.OrgID)); err != nil {
		return "", err
	}
	resource, ok := canonicalActionRegistry.LookupResource(r.Kind)
	if !ok {
		return "", fmt.Errorf("authz: unknown resource kind %q", r.Kind)
	}
	if err := validateCanonicalID(r.ID, true); err != nil {
		return "", fmt.Errorf("authz: invalid %s object ID: %w", r.Kind, err)
	}
	if r.Kind == "organization" && r.ID != strings.TrimPrefix(string(r.OrgID), "org:") {
		return "", fmt.Errorf("authz: organization object %q does not match %q", r.ID, r.OrgID)
	}
	return resource.OpenFGAType + ":" + r.ID, nil
}

// PublicationEdge is a compiled ResourcePolicy parent path.
type PublicationEdge struct {
	Resource ResourceRef
	Parent   ResourceRef
}

// Validate checks resource/parent applicability and the organization boundary.
func (e PublicationEdge) Validate() error {
	if _, err := e.Resource.OpenFGAObject(); err != nil {
		return fmt.Errorf("authz: invalid publication resource: %w", err)
	}
	if _, err := e.Parent.OpenFGAObject(); err != nil {
		return fmt.Errorf("authz: invalid publication parent: %w", err)
	}
	if e.Resource.OrgID != e.Parent.OrgID {
		return fmt.Errorf("authz: publication crosses organizations %q and %q", e.Resource.OrgID, e.Parent.OrgID)
	}
	resource, _ := canonicalActionRegistry.LookupResource(e.Resource.Kind)
	allowed := false
	for _, parent := range resource.Parents {
		if parent.Kind == e.Parent.Kind && parent.Purpose == ParentEdgePublication {
			allowed = true
			break
		}
	}
	if !allowed {
		return fmt.Errorf("authz: %s is not a publication parent of %s", e.Parent.Kind, e.Resource.Kind)
	}
	if e.Parent.Kind == "organization" && e.Parent.ID != strings.TrimPrefix(string(e.Resource.OrgID), "org:") {
		return fmt.Errorf("authz: organization publication parent %q does not match %q", e.Parent.ID, e.Resource.OrgID)
	}
	return nil
}

// Tuple renders a validated publication edge.
func (e PublicationEdge) Tuple() (Tuple, error) {
	if err := e.Validate(); err != nil {
		return Tuple{}, err
	}
	user, _ := e.Parent.OpenFGAObject()
	object, _ := e.Resource.OpenFGAObject()
	return Tuple{User: user, Relation: RelationParent, Object: object}, nil
}

func validateSelectorCapabilities(resource ResourceSpec) error {
	allowedKinds := map[SelectorValueKind]struct{}{
		SelectorValueString: {}, SelectorValueEnum: {}, SelectorValueCapabilityRef: {},
	}
	allowedFields := map[string]struct{}{
		"source": {}, "sourceId": {}, "capabilityRef": {}, "clusterId": {}, "category": {}, "trustTier": {},
	}
	seen := make(map[string]struct{}, len(resource.Selectors))
	for _, selector := range resource.Selectors {
		if _, ok := allowedFields[selector.Field]; !ok {
			return fmt.Errorf("authz: resource %s has unsupported selector %q", resource.Kind, selector.Field)
		}
		if _, ok := allowedKinds[selector.Kind]; !ok {
			return fmt.Errorf("authz: selector %s has invalid value kind %q", selector.Field, selector.Kind)
		}
		if _, duplicate := seen[selector.Field]; duplicate {
			return fmt.Errorf("authz: resource %s repeats selector %q", resource.Kind, selector.Field)
		}
		seen[selector.Field] = struct{}{}
		if selector.Kind == SelectorValueEnum && len(selector.Values) == 0 {
			return fmt.Errorf("authz: enum selector %s has no values", selector.Field)
		}
	}
	return nil
}

func validateParentCycles(resources []ResourceSpec, byKind map[string]ResourceSpec) error {
	const (
		visiting = 1
		visited  = 2
	)
	state := make(map[string]int, len(resources))
	var visit func(string) error
	visit = func(kind string) error {
		switch state[kind] {
		case visiting:
			return fmt.Errorf("authz: resource parent cycle includes %s", kind)
		case visited:
			return nil
		}
		state[kind] = visiting
		for _, parent := range byKind[kind].Parents {
			if err := visit(parent.Kind); err != nil {
				return err
			}
		}
		state[kind] = visited
		return nil
	}
	for _, resource := range resources {
		if err := visit(resource.Kind); err != nil {
			return err
		}
	}
	return nil
}

func parentSignature(resource ResourceSpec, resources map[string]ResourceSpec) string {
	parts := make([]string, 0, len(resource.Parents))
	for _, parent := range resource.Parents {
		parts = append(parts, resources[parent.Kind].OpenFGAType+":"+string(parent.Purpose))
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

func hasPublicationParent(resource ResourceSpec) bool {
	for _, parent := range resource.Parents {
		if parent.Purpose == ParentEdgePublication {
			return true
		}
	}
	return false
}

func actionAppliesTo(action ActionSpec, resourceKind string) bool {
	for _, candidate := range action.Resources {
		if candidate == resourceKind {
			return true
		}
	}
	return false
}

func relationNameForAction(actionID string) string {
	return strings.ReplaceAll(actionID, ".", "_")
}

func validateOrganizationID(orgID string) error {
	if !strings.HasPrefix(orgID, "org:") || strings.Count(orgID, ":") != 1 {
		return fmt.Errorf("authz: organization ID %q must use org:<id>", orgID)
	}
	if err := validateCanonicalID(strings.TrimPrefix(orgID, "org:"), false); err != nil {
		return fmt.Errorf("authz: invalid organization ID %q: %w", orgID, err)
	}
	return nil
}

func validateCanonicalID(value string, allowSlash bool) error {
	if value == "" || len(value) > 512 {
		return fmt.Errorf("ID length must be between 1 and 512 bytes")
	}
	for index := 0; index < len(value); index++ {
		char := value[index]
		alphaNumeric := char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9'
		if index == 0 && !alphaNumeric {
			return fmt.Errorf("ID must start with an alphanumeric character")
		}
		if alphaNumeric || char == '-' || char == '_' || char == '.' || char == '=' || allowSlash && char == '/' {
			continue
		}
		return fmt.Errorf("ID contains forbidden character %q", char)
	}
	return nil
}

func (r Registry) clone() Registry {
	return Registry{actions: cloneActions(r.actions), resources: cloneResources(r.resources)}
}

func (r *Registry) sort() {
	sort.Slice(r.actions, func(i, j int) bool { return r.actions[i].ID < r.actions[j].ID })
	sort.Slice(r.resources, func(i, j int) bool { return r.resources[i].Kind < r.resources[j].Kind })
}

func cloneActions(actions []ActionSpec) []ActionSpec {
	cloned := make([]ActionSpec, len(actions))
	for index, action := range actions {
		cloned[index] = cloneAction(action)
	}
	return cloned
}

func cloneAction(action ActionSpec) ActionSpec {
	action.Resources = append([]string(nil), action.Resources...)
	return action
}

func cloneResources(resources []ResourceSpec) []ResourceSpec {
	cloned := make([]ResourceSpec, len(resources))
	for index, resource := range resources {
		cloned[index] = cloneResource(resource)
	}
	return cloned
}

func cloneResource(resource ResourceSpec) ResourceSpec {
	resource.Parents = append([]ParentSpec(nil), resource.Parents...)
	resource.Selectors = append([]SelectorCapability(nil), resource.Selectors...)
	for index := range resource.Selectors {
		resource.Selectors[index].Values = append([]string(nil), resource.Selectors[index].Values...)
	}
	return resource
}

func identityAction(id, displayName, description string, resources ...string) ActionSpec {
	return ActionSpec{ID: id, DisplayName: displayName, Description: description, Class: ActionClassIdentity, Resources: resources}
}

func sensitiveIdentityAction(id, displayName, description string, resources ...string) ActionSpec {
	action := identityAction(id, displayName, description, resources...)
	action.Sensitive = true
	action.HighRisk = true
	return action
}

func publicationAction(id, displayName, description, resource string) ActionSpec {
	return ActionSpec{ID: id, DisplayName: displayName, Description: description, Class: ActionClassPublication, Resources: []string{resource}, HighRisk: true}
}

var canonicalActionRegistry = Registry{
	resources: []ResourceSpec{
		{Kind: "organization", OpenFGAType: "organization"},
		{Kind: "catalog_item", OpenFGAType: "catalog_item", WholeType: true,
			Parents: []ParentSpec{{Kind: "organization", Purpose: ParentEdgePublication}, {Kind: "cluster", Purpose: ParentEdgePublication}},
			Selectors: []SelectorCapability{
				{Field: "source", Kind: SelectorValueEnum, Values: []string{"curated", "discovered", "platform", "template"}},
				{Field: "sourceId", Kind: SelectorValueString},
				{Field: "capabilityRef", Kind: SelectorValueCapabilityRef},
				{Field: "clusterId", Kind: SelectorValueString},
				{Field: "category", Kind: SelectorValueString},
				{Field: "trustTier", Kind: SelectorValueString},
			}},
		{Kind: "template", OpenFGAType: "catalog_item", WholeType: true,
			Parents: []ParentSpec{{Kind: "organization", Purpose: ParentEdgePublication}, {Kind: "cluster", Purpose: ParentEdgePublication}},
			Selectors: []SelectorCapability{
				{Field: "sourceId", Kind: SelectorValueString},
				{Field: "clusterId", Kind: SelectorValueString},
				{Field: "category", Kind: SelectorValueString},
				{Field: "trustTier", Kind: SelectorValueString},
			}},
		{Kind: "scaffold_run", OpenFGAType: "scaffold_run", WholeType: true, Parents: []ParentSpec{{Kind: "organization", Purpose: ParentEdgeStructural}}},
		{Kind: "cluster", OpenFGAType: "cluster", WholeType: true, Parents: []ParentSpec{{Kind: "organization", Purpose: ParentEdgeStructural}}, Selectors: []SelectorCapability{{Field: "clusterId", Kind: SelectorValueString}}},
		{Kind: "resource_instance", OpenFGAType: "resource_instance", WholeType: true, Parents: []ParentSpec{{Kind: "cluster", Purpose: ParentEdgeStructural}}, Selectors: []SelectorCapability{
			{Field: "clusterId", Kind: SelectorValueString}, {Field: "sourceId", Kind: SelectorValueString}, {Field: "capabilityRef", Kind: SelectorValueCapabilityRef},
		}},
		{Kind: "resource_target", OpenFGAType: "resource_target", WholeType: true, Parents: []ParentSpec{{Kind: "organization", Purpose: ParentEdgeStructural}}, Selectors: []SelectorCapability{{Field: "clusterId", Kind: SelectorValueString}}},
		{Kind: "cloud_account", OpenFGAType: "cloud_account", WholeType: true, Parents: []ParentSpec{{Kind: "organization", Purpose: ParentEdgeStructural}}},
		{Kind: "policy_pack", OpenFGAType: "policy_pack", WholeType: true, Parents: []ParentSpec{{Kind: "organization", Purpose: ParentEdgeStructural}}},
		{Kind: "cluster_set", OpenFGAType: "cluster_set", WholeType: true, Parents: []ParentSpec{{Kind: "organization", Purpose: ParentEdgeStructural}}},
		{Kind: "tenant_zone", OpenFGAType: "tenant_zone", WholeType: true, Parents: []ParentSpec{{Kind: "organization", Purpose: ParentEdgeStructural}}},
		{Kind: "extension", OpenFGAType: "extension", WholeType: true, Parents: []ParentSpec{{Kind: "organization", Purpose: ParentEdgeStructural}}},
		{Kind: "rollout", OpenFGAType: "rollout", WholeType: true, Parents: []ParentSpec{{Kind: "organization", Purpose: ParentEdgeStructural}}},
		{Kind: "drift_event", OpenFGAType: "drift_event", WholeType: true, Parents: []ParentSpec{{Kind: "organization", Purpose: ParentEdgeStructural}}},
		{Kind: "approval_request", OpenFGAType: "approval_request", WholeType: true, Parents: []ParentSpec{{Kind: "organization", Purpose: ParentEdgeStructural}}},
		{Kind: "audit_event", OpenFGAType: "audit_event", WholeType: true, Parents: []ParentSpec{{Kind: "organization", Purpose: ParentEdgeStructural}}},
		{Kind: "notification_endpoint", OpenFGAType: "notification_endpoint", WholeType: true, Parents: []ParentSpec{{Kind: "organization", Purpose: ParentEdgeStructural}}},
		{Kind: "secret_store", OpenFGAType: "secret_store", WholeType: true, Parents: []ParentSpec{{Kind: "organization", Purpose: ParentEdgeStructural}}},
		{Kind: "addon", OpenFGAType: "addon", WholeType: true, Parents: []ParentSpec{{Kind: "organization", Purpose: ParentEdgeStructural}}, Selectors: []SelectorCapability{
			{Field: "clusterId", Kind: SelectorValueString}, {Field: "sourceId", Kind: SelectorValueString},
		}},
	},
	actions: []ActionSpec{
		identityAction("organization.read", "Read organization", "Read the organization profile and status", "organization"),
		identityAction("analytics.read", "Read adoption analytics", "Read organization adoption aggregates and RICE proposals", "organization"),
		identityAction("analytics.rice.draft", "Draft RICE proposals", "Create and edit RICE drafts and refresh Reach snapshots", "organization"),
		identityAction("analytics.rice.finalize", "Finalize RICE proposals", "Edit manual RICE scores and finalize proposals", "organization"),
		identityAction("organization.settings.write", "Edit organization settings", "Edit organization settings", "organization"),
		sensitiveIdentityAction("organization.members.manage", "Manage organization members", "Invite and remove organization and team members", "organization"),
		sensitiveIdentityAction("organization.teams.manage", "Manage organization teams", "Create, update, and delete organization teams", "organization"),
		sensitiveIdentityAction("organization.identity.manage", "Manage organization identity", "Administer identity clients and brokered identity providers", "organization"),
		identityAction("verification.suites.read", "Read verification suites", "List admitted verification suite releases", "organization"),
		sensitiveIdentityAction("verification.suites.manage", "Manage verification suites", "Preview and import exact verification suite releases", "organization"),
		sensitiveIdentityAction("organization.admin", "Administer organization", "Perform irreversible organization administration", "organization"),
		identityAction("iam.self.read", "Read own access", "Read the caller's own bindings and effective access", "organization"),
		identityAction("iam.read", "Read IAM configuration", "Read organization IAM documents and access", "organization"),
		sensitiveIdentityAction("iam.apply", "Apply identity IAM", "Plan and apply identity Policies, Roles, and RoleBindings", "organization"),
		identityAction("catalog.sources.manage", "Manage catalog sources", "Administer organization catalog sources", "organization"),
		sensitiveIdentityAction("catalog.resource_policies.apply", "Apply catalog ResourcePolicies", "Apply organization-owned catalog ResourcePolicies", "organization"),
		identityAction("templates.sources.manage", "Manage template sources", "Administer trusted template sources", "organization"),
		sensitiveIdentityAction("templates.resource_policies.apply", "Apply template ResourcePolicies", "Apply organization-owned template ResourcePolicies", "organization"),
		identityAction("clusters.register", "Register clusters", "Register clusters in the organization", "organization"),
		identityAction("cloud_accounts.register", "Register cloud accounts", "Register organization cloud accounts", "organization"),
		sensitiveIdentityAction("extensions.extensions.register", "Register extensions", "Register organization extensions", "organization"),
		sensitiveIdentityAction("approvals.policies.manage", "Manage approval policy", "Administer organization approval policy", "organization"),
		identityAction("catalog.items.read", "Read catalog items", "Read published catalog items and versions", "catalog_item"),
		identityAction("catalog.items.use", "Use catalog items", "Select and use published catalog capabilities", "catalog_item"),
		identityAction("catalog.items.pin", "Pin catalog items", "Pin catalog item versions", "catalog_item"),
		identityAction("templates.templates.read", "Read templates", "Read published software templates and versions", "template"),
		identityAction("templates.runs.create", "Create scaffold runs", "Create scaffold runs from published templates", "template"),
		identityAction("templates.runs.read", "Read scaffold runs", "Read scaffold run state", "scaffold_run"),
		identityAction("templates.runs.cancel", "Cancel scaffold runs", "Cancel active scaffold runs", "scaffold_run"),
		identityAction("templates.runs.retry", "Retry scaffold runs", "Retry failed scaffold runs", "scaffold_run"),
		identityAction("clusters.clusters.read", "Read clusters", "Read cluster registration, health, and capabilities", "cluster"),
		identityAction("clusters.clusters.cordon", "Cordon clusters", "Cordon registered clusters", "cluster"),
		sensitiveIdentityAction("clusters.clusters.decommission", "Decommission clusters", "Decommission registered clusters", "cluster"),
		sensitiveIdentityAction("clusters.kubectl", "Use kubectl proxy", "Open proxied kubectl sessions", "cluster"),
		identityAction("clusters.access_grants.review", "Review cluster grants", "Review proposed ClusterAccessGrants", "cluster"),
		sensitiveIdentityAction("clusters.access_grants.confirm", "Confirm cluster grants", "Confirm reviewed ClusterAccessGrants", "cluster"),
		sensitiveIdentityAction("clusters.access_grants.manage", "Manage cluster grants", "Manage confirmed ClusterAccessGrants", "cluster"),
		identityAction("resource_instances.read", "Read resource instances", "Read deployed resource instances and status", "resource_instance"),
		identityAction("resource_instances.create", "Create resource instances", "Create resource instances on selected targets", "organization", "cluster", "resource_instance", "resource_target"),
		identityAction("resource_instances.update", "Update resource instances", "Update deployed resource instances", "resource_instance"),
		identityAction("resource_instances.rollback", "Roll back resource instances", "Roll back deployed resource instances", "resource_instance"),
		sensitiveIdentityAction("resource_instances.delete", "Delete resource instances", "Delete deployed resource instances", "resource_instance"),
		identityAction("resource_targets.read", "Read resource targets", "Read organization resource targets", "resource_target"),
		identityAction("resource_targets.use", "Use resource targets", "Consume organization resource targets", "resource_target"),
		sensitiveIdentityAction("resource_targets.manage", "Manage resource targets", "Administer organization resource targets", "organization", "resource_target"),
		identityAction("cloud_accounts.read", "Read cloud accounts", "Read organization cloud accounts", "cloud_account"),
		identityAction("cloud_accounts.manage", "Manage cloud accounts", "Administer organization cloud accounts", "cloud_account"),
		identityAction("policies.packs.read", "Read policy packs", "Read organization policy packs", "organization", "policy_pack"),
		identityAction("policies.packs.manage", "Manage policy packs", "Administer organization policy packs", "organization", "policy_pack"),
		identityAction("fleet.cluster_sets.read", "Read cluster sets", "Read organization cluster sets", "cluster_set"),
		identityAction("fleet.cluster_sets.manage", "Manage cluster sets", "Administer organization cluster sets", "organization", "cluster_set"),
		identityAction("zones.zones.read", "Read tenant zones", "Read organization tenant zones", "tenant_zone"),
		identityAction("zones.zones.manage", "Manage tenant zones", "Administer organization tenant zones", "organization", "tenant_zone"),
		identityAction("extensions.extensions.read", "Read extensions", "Read organization extensions", "extension"),
		identityAction("extensions.extensions.invoke", "Invoke extensions", "Invoke organization extension backends", "extension"),
		sensitiveIdentityAction("extensions.extensions.manage", "Manage extensions", "Administer organization extensions", "extension"),
		identityAction("fleet.rollouts.read", "Read rollouts", "Read organization rollouts", "rollout"),
		identityAction("fleet.rollouts.manage", "Manage rollouts", "Administer organization rollouts", "organization", "rollout"),
		identityAction("fleet.drift.read", "Read drift events", "Read organization drift events", "drift_event"),
		identityAction("approvals.requests.read", "Read approval requests", "Read organization approval requests", "approval_request"),
		sensitiveIdentityAction("approvals.requests.decide", "Decide approval requests", "Decide organization approval requests", "approval_request"),
		identityAction("audit.events.read", "Read audit events", "Read organization audit events", "organization", "audit_event"),
		sensitiveIdentityAction("audit.events.export", "Export audit events", "Export organization audit events in bulk", "organization", "audit_event"),
		identityAction("notifications.endpoints.read", "Read notification endpoints", "Read organization notification endpoints", "notification_endpoint"),
		identityAction("notifications.endpoints.manage", "Manage notification endpoints", "Create, update, delete, and test notification endpoints", "organization", "notification_endpoint"),
		identityAction("secret_stores.read", "Read secret stores", "Read secret store configuration and delivery status", "organization", "secret_store"),
		sensitiveIdentityAction("secret_stores.manage", "Manage secret stores", "Create, update, and delete organization secret stores", "organization", "secret_store"),
		identityAction("clusters.feature_flags.read", "Read cluster feature flags", "Read exact-cluster feature flag overrides", "cluster"),
		sensitiveIdentityAction("clusters.feature_flags.manage", "Manage cluster feature flags", "Set and clear exact-cluster feature flag overrides", "cluster"),
		identityAction("addons.addons.read", "Read addons", "Read organization addon state", "addon"),
		sensitiveIdentityAction("addons.addons.manage", "Manage addons", "Update, delete, and enable pruning for organization addons", "addon"),
		sensitiveIdentityAction("addons.addons.adopt", "Adopt addons", "Adopt catalog packages on an exact cluster", "cluster"),
		publicationAction("catalog.items.publish", "Publish catalog items", "Compile catalog ResourcePolicy publication paths", "catalog_item"),
		publicationAction("templates.templates.publish", "Publish templates", "Compile template ResourcePolicy publication paths", "template"),
	},
}
