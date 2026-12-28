package iam

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/7K-Inari/inari-server/internal/authz"
)

// ValidationError identifies one stable document validation failure.
type ValidationError struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("%s: %s (%s)", e.Field, e.Message, e.Code)
}

// ValidationErrors is a deterministic collection of document failures.
type ValidationErrors []ValidationError

func (e ValidationErrors) Error() string {
	if len(e) == 0 {
		return "iam validation failed"
	}
	parts := make([]string, 0, len(e))
	for _, item := range e {
		parts = append(parts, fmt.Sprintf("%s: %s (%s)", item.Field, item.Message, item.Code))
	}
	return "iam validation failed: " + strings.Join(parts, "; ")
}

func sortValidationErrors(errs ValidationErrors) {
	sort.Slice(errs, func(i, j int) bool {
		if errs[i].Field != errs[j].Field {
			return errs[i].Field < errs[j].Field
		}
		if errs[i].Code != errs[j].Code {
			return errs[i].Code < errs[j].Code
		}
		return errs[i].Message < errs[j].Message
	})
}

const (
	maxDocumentName    = 63
	maxDisplayName     = 256
	maxDescription     = 4096
	maxStatements      = 128
	maxActions         = 128
	maxResources       = 512
	maxPolicyRefs      = 128
	maxSubjects        = 256
	maxClusterIDs      = 256
	maxSelectorValue   = 512
	maxDecodedDocument = 1 << 20
)

var (
	documentNamePattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	sidPattern          = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,127}$`)
)

// DecodeJSONDocument strictly decodes one IAM JSON document.
func DecodeJSONDocument(data []byte, out any) error {
	if len(data) == 0 || len(data) > maxDecodedDocument {
		return &ValidationError{Field: "document", Code: "invalid_document", Message: "document is empty or exceeds the payload limit"}
	}
	var raw any
	if err := json.Unmarshal(data, &raw); err == nil && containsKey(raw, "condition") {
		return &ValidationError{Field: "condition", Code: "unsupported_condition", Message: "arbitrary IAM conditions are not supported"}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		code := "invalid_document"
		if strings.Contains(err.Error(), "unknown field") {
			code = "unknown_field"
		}
		return &ValidationError{Field: "document", Code: code, Message: err.Error()}
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return &ValidationError{Field: "document", Code: "invalid_document", Message: "exactly one JSON document is required"}
	}
	return nil
}

func containsKey(value any, key string) bool {
	switch typed := value.(type) {
	case map[string]any:
		for name, child := range typed {
			if name == key || containsKey(child, key) {
				return true
			}
		}
	case []any:
		for _, child := range typed {
			if containsKey(child, key) {
				return true
			}
		}
	}
	return false
}

// ValidatePolicy checks pure organization/registry statement invariants.
func ValidatePolicy(policy Policy) error {
	errs := validateMeta(policy.DocumentMeta)
	if len(policy.Statements) == 0 || len(policy.Statements) > maxStatements {
		errs.add("statements", "required", "Policy must contain between 1 and 128 statements")
	}
	seenSids := map[string]struct{}{}
	for index, statement := range policy.Statements {
		prefix := fmt.Sprintf("statements[%d]", index)
		validateSid(statement.Sid, prefix+".sid", seenSids, &errs)
		validateEffect(statement.Effect, prefix+".effect", &errs)
		kind, selectionOK := validateSelection(policy.OrgID, statement.Resources, statement.ResourceSelector, prefix, &errs)
		validateActions(statement.Actions, kind, authz.ActionClassIdentity, prefix+".actions", selectionOK, &errs)
	}
	return errs.result()
}

// ValidateRole checks pure Role composition invariants.
func ValidateRole(role Role) error {
	errs := validateMeta(role.DocumentMeta)
	if len(role.PolicyRefs) == 0 || len(role.PolicyRefs) > maxPolicyRefs {
		errs.add("policyRefs", "required", "Role must contain between 1 and 128 identity policyRefs")
	}
	seen := map[string]struct{}{}
	for index, ref := range role.PolicyRefs {
		field := fmt.Sprintf("policyRefs[%d]", index)
		if !validDocumentName(ref) {
			errs.add(field, "invalid_reference", "policyRef must be a DNS-1123 Policy name")
		}
		if _, duplicate := seen[ref]; duplicate {
			errs.add(field, "duplicate", "duplicate policyRef")
		}
		seen[ref] = struct{}{}
	}
	return errs.result()
}

// ValidateRoleBinding checks pure subject and roleRef invariants.
func ValidateRoleBinding(binding RoleBinding) error {
	errs := validateMeta(binding.DocumentMeta)
	if !validDocumentName(binding.RoleRef) {
		errs.add("roleRef", "invalid_reference", "roleRef must be a DNS-1123 Role name")
	}
	if len(binding.Subjects) == 0 || len(binding.Subjects) > maxSubjects {
		errs.add("subjects", "required", "RoleBinding must contain between 1 and 256 subjects")
	}
	seen := map[string]struct{}{}
	for index, subject := range binding.Subjects {
		field := fmt.Sprintf("subjects[%d]", index)
		key := string(subject.Kind) + "\x00" + subject.Name
		if _, duplicate := seen[key]; duplicate {
			errs.add(field, "duplicate", "duplicate subject")
		}
		seen[key] = struct{}{}
		switch subject.Kind {
		case SubjectTeam:
			if !validDocumentName(subject.Name) {
				errs.add(field+".name", "invalid_subject", "team subject must be a DNS-1123 team name")
			}
		case SubjectUser:
			if subject.Name == "*" || !validCanonicalID(subject.Name, false) {
				errs.add(field+".name", "invalid_subject", "user subject must be a raw canonical user ID")
			}
		default:
			errs.add(field+".kind", "invalid_subject", "only Team and User subjects are supported")
		}
	}
	return errs.result()
}

// ValidateResourcePolicy checks pure publication statement invariants.
func ValidateResourcePolicy(policy ResourcePolicy) error {
	errs := validateMeta(policy.DocumentMeta)
	if len(policy.Statements) == 0 || len(policy.Statements) > maxStatements {
		errs.add("statements", "required", "ResourcePolicy must contain between 1 and 128 statements")
	}
	seenSids := map[string]struct{}{}
	for index, statement := range policy.Statements {
		prefix := fmt.Sprintf("statements[%d]", index)
		validateSid(statement.Sid, prefix+".sid", seenSids, &errs)
		validateEffect(statement.Effect, prefix+".effect", &errs)
		kind, selectionOK := validateSelection(policy.OrgID, statement.Resources, statement.ResourceSelector, prefix, &errs)
		if kind != "" && kind != "catalog_item" && kind != "template" {
			errs.add(prefix, "invalid_resource", "ResourcePolicies support only catalog_item and template publication")
			selectionOK = false
		}
		if statement.Action == "" {
			errs.add(prefix+".action", "required", "publication action is required")
		} else if selectionOK {
			if _, err := authz.CanonicalActionRegistry().ExpandActions(statement.Action, kind, authz.ActionClassPublication); err != nil {
				errs.add(prefix+".action", "unknown_action", err.Error())
			}
		}
		validateClusterIDs(statement.ClusterIDs, prefix+".clusterIds", &errs)
	}
	return errs.result()
}

func validateMeta(meta DocumentMeta) ValidationErrors {
	var errs ValidationErrors
	if _, err := organizationToken(meta.OrgID); err != nil {
		if validation, ok := err.(*ValidationError); ok {
			errs = append(errs, *validation)
		}
	}
	if !validDocumentName(meta.Name) {
		errs.add("name", "invalid_name", "document name must be a DNS-1123 label of at most 63 bytes")
	}
	if len(meta.DisplayName) > maxDisplayName {
		errs.add("displayName", "too_large", "displayName exceeds 256 bytes")
	}
	if len(meta.Description) > maxDescription {
		errs.add("description", "too_large", "description exceeds 4096 bytes")
	}
	return errs
}

func validDocumentName(value string) bool {
	return len(value) > 0 && len(value) <= maxDocumentName && documentNamePattern.MatchString(value)
}

func validateSid(sid, field string, seen map[string]struct{}, errs *ValidationErrors) {
	if !sidPattern.MatchString(sid) {
		errs.add(field, "invalid_sid", "Sid must start with a letter and contain only letters, digits, underscores, or hyphens")
	}
	if _, duplicate := seen[sid]; duplicate {
		errs.add(field, "duplicate", "duplicate Sid")
	}
	seen[sid] = struct{}{}
}

func validateEffect(effect Effect, field string, errs *ValidationErrors) {
	if effect != EffectAllow && effect != EffectDeny {
		errs.add(field, "invalid_effect", "effect must be Allow or Deny")
	}
}

func validateSelection(orgID string, resources []string, selector *ResourceSelector, prefix string, errs *ValidationErrors) (string, bool) {
	if len(resources) > 0 == (selector != nil) {
		errs.add(prefix, "invalid_selection", "exactly one of resources or resourceSelector is required")
		return "", false
	}
	if len(resources) > maxResources {
		errs.add(prefix+".resources", "too_large", "statement exceeds the resource limit")
		return "", false
	}
	if selector != nil {
		return validateSelector(*selector, prefix+".resourceSelector", errs)
	}
	kind := ""
	valid := true
	seen := map[string]struct{}{}
	for index, value := range resources {
		field := fmt.Sprintf("%s.resources[%d]", prefix, index)
		if _, duplicate := seen[value]; duplicate {
			errs.add(field, "duplicate", "duplicate resource")
			valid = false
		}
		seen[value] = struct{}{}
		irn, err := ParseIRN(value)
		if err != nil {
			addValidationError(errs, field, err)
			valid = false
			continue
		}
		if err := irn.ValidateForOrg(orgID); err != nil {
			addValidationError(errs, field, err)
			valid = false
			continue
		}
		if kind == "" {
			kind = irn.ResourceType
		} else if kind != irn.ResourceType {
			errs.add(field, "mixed_resource_types", "each statement must target exactly one logical resource kind")
			valid = false
		}
	}
	return kind, valid && kind != ""
}

func validateSelector(selector ResourceSelector, prefix string, errs *ValidationErrors) (string, bool) {
	resource, ok := authz.CanonicalActionRegistry().LookupResource(selector.ResourceType)
	if !ok {
		errs.add(prefix+".resourceType", "unknown_resource", "selector resourceType is not registered")
		return "", false
	}
	capabilities := map[string]authz.SelectorCapability{}
	for _, capability := range resource.Selectors {
		capabilities[capability.Field] = capability
	}
	valid := true
	checkField := func(field, value string) (authz.SelectorCapability, bool) {
		if value == "" {
			return authz.SelectorCapability{}, true
		}
		capability, supported := capabilities[field]
		if !supported {
			errs.add(prefix+"."+field, "unsupported_selector", "selector field is not supported for this resource")
			valid = false
			return capability, false
		}
		if len(value) > maxSelectorValue || strings.TrimSpace(value) == "" {
			errs.add(prefix+"."+field, "invalid_selector", "selector value is empty or too large")
			valid = false
		}
		return capability, true
	}
	if capability, present := checkField("source", selector.Source); present && selector.Source != "" {
		allowed := false
		for _, value := range capability.Values {
			if selector.Source == value {
				allowed = true
			}
		}
		if !allowed {
			errs.add(prefix+".source", "invalid_selector", "selector source is not an allowlisted enum value")
			valid = false
		}
	}
	checkField("sourceId", selector.SourceID)
	checkField("clusterId", selector.ClusterID)
	if selector.ClusterID != "" && !validCanonicalID(selector.ClusterID, false) {
		errs.add(prefix+".clusterId", "invalid_selector", "clusterId must be a canonical exact cluster ID")
		valid = false
	}
	checkField("category", selector.Category)
	checkField("trustTier", selector.TrustTier)
	if selector.CapabilityRef != nil {
		if _, supported := capabilities["capabilityRef"]; !supported {
			errs.add(prefix+".capabilityRef", "unsupported_selector", "capabilityRef is not supported for this resource")
			valid = false
		} else if selector.CapabilityRef.APIGroup == "" || selector.CapabilityRef.Kind == "" ||
			len(selector.CapabilityRef.APIGroup) > maxSelectorValue || len(selector.CapabilityRef.Kind) > maxSelectorValue ||
			len(selector.CapabilityRef.Version) > maxSelectorValue || strings.ContainsAny(selector.CapabilityRef.APIGroup+selector.CapabilityRef.Kind+selector.CapabilityRef.Version, "\x00\r\n") {
			errs.add(prefix+".capabilityRef", "invalid_selector", "capabilityRef requires bounded apiGroup and kind values")
			valid = false
		}
	}
	return selector.ResourceType, valid
}

func validateActions(actions []string, kind string, class authz.ActionClass, field string, selectionOK bool, errs *ValidationErrors) {
	if len(actions) == 0 || len(actions) > maxActions {
		errs.add(field, "required", "statement must contain between 1 and 128 actions")
		return
	}
	seen := map[string]struct{}{}
	for index, action := range actions {
		itemField := fmt.Sprintf("%s[%d]", field, index)
		if _, duplicate := seen[action]; duplicate {
			errs.add(itemField, "duplicate", "duplicate action")
		}
		seen[action] = struct{}{}
		if selectionOK {
			if _, err := authz.CanonicalActionRegistry().ExpandActions(action, kind, class); err != nil {
				errs.add(itemField, "unknown_action", err.Error())
			}
		}
	}
}

func validateClusterIDs(clusterIDs []string, field string, errs *ValidationErrors) {
	if len(clusterIDs) > maxClusterIDs {
		errs.add(field, "too_large", "clusterIds exceeds the cluster limit")
	}
	seen := map[string]struct{}{}
	for index, id := range clusterIDs {
		itemField := fmt.Sprintf("%s[%d]", field, index)
		if id == "*" || !validCanonicalID(id, false) {
			errs.add(itemField, "invalid_reference", "clusterIds must contain exact canonical cluster IDs")
		}
		if _, duplicate := seen[id]; duplicate {
			errs.add(itemField, "duplicate", "duplicate cluster ID")
		}
		seen[id] = struct{}{}
	}
}

func addValidationError(errs *ValidationErrors, field string, err error) {
	if validation, ok := err.(*ValidationError); ok {
		copy := *validation
		copy.Field = field
		*errs = append(*errs, copy)
		return
	}
	errs.add(field, "invalid_irn", err.Error())
}

func (e *ValidationErrors) add(field, code, message string) {
	*e = append(*e, ValidationError{Field: field, Code: code, Message: message})
}

func (e ValidationErrors) result() error {
	if len(e) == 0 {
		return nil
	}
	sortValidationErrors(e)
	return e
}
