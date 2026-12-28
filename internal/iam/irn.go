package iam

import (
	"fmt"
	"strings"

	"github.com/7K-Inari/inari-server/internal/authz"
)

// IRN is an Inari Resource Name.
type IRN struct {
	Service      string
	Organization string
	ResourceType string
	ResourceID   string
	WholeType    bool
}

var resourceServices = map[string]string{
	"organization":          "tenancy",
	"catalog_item":          "catalog",
	"template":              "templates",
	"scaffold_run":          "templates",
	"cluster":               "clusters",
	"resource_instance":     "resources",
	"resource_target":       "resourcetargets",
	"cloud_account":         "cloudaccounts",
	"policy_pack":           "policies",
	"cluster_set":           "fleet",
	"tenant_zone":           "zones",
	"extension":             "extensions",
	"rollout":               "fleet",
	"drift_event":           "fleet",
	"approval_request":      "approvals",
	"audit_event":           "audit",
	"notification_endpoint": "notifications",
	"secret_store":          "secretstores",
	"addon":                 "addons",
}

// ParseIRN parses and validates an IRN.
func ParseIRN(value string) (IRN, error) {
	invalid := func(message string) (IRN, error) {
		return IRN{}, &ValidationError{Field: "resources", Code: "invalid_irn", Message: message}
	}
	if value == "" || len(value) > 4096 {
		return invalid("IRN length must be between 1 and 4096 bytes")
	}
	parts := strings.Split(value, ":")
	if len(parts) != 5 || parts[0] != "irn" || parts[1] != "inari" {
		return invalid("IRN must use irn:inari:<service>:<organization>:<resource-type>/<resource-id>")
	}
	service, organization, resourcePath := parts[2], parts[3], parts[4]
	path := strings.SplitN(resourcePath, "/", 2)
	if len(path) != 2 || path[0] == "" || path[1] == "" {
		return invalid("IRN resource path must contain a non-empty type and ID")
	}
	kind, id := path[0], path[1]
	canonicalService, ok := resourceServices[kind]
	if !ok || service == "" || service != canonicalService {
		return invalid("IRN service and resource type are not a registered pair")
	}
	if organization == "*" || !validCanonicalID(organization, false) {
		return invalid("IRN organization is empty, malformed, or a wildcard")
	}
	whole := id == "*"
	if whole {
		resource, found := authz.CanonicalActionRegistry().LookupResource(kind)
		if !found || !resource.WholeType {
			return invalid("resource type does not support whole-type selection")
		}
	} else if !validCanonicalID(id, true) || strings.Contains(id, "*") {
		return invalid("IRN resource ID is malformed or contains a partial wildcard")
	}
	if kind == "organization" && (whole || id != organization) {
		return invalid("organization IRN must identify its own exact organization")
	}
	return IRN{Service: service, Organization: organization, ResourceType: kind, ResourceID: id, WholeType: whole}, nil
}

// NewIRN constructs a validated IRN from canonical parts.
func NewIRN(orgID, resourceType, resourceID string) (IRN, error) {
	organization, err := organizationToken(orgID)
	if err != nil {
		return IRN{}, err
	}
	service, ok := resourceServices[resourceType]
	if !ok {
		return IRN{}, &ValidationError{Field: "resources", Code: "unknown_resource", Message: fmt.Sprintf("unknown resource type %q", resourceType)}
	}
	return ParseIRN("irn:inari:" + service + ":" + organization + ":" + resourceType + "/" + resourceID)
}

// String returns the canonical IRN representation.
func (r IRN) String() string {
	return "irn:inari:" + r.Service + ":" + r.Organization + ":" + r.ResourceType + "/" + r.ResourceID
}

// ValidateForOrg proves the IRN belongs to orgID.
func (r IRN) ValidateForOrg(orgID string) error {
	organization, err := organizationToken(orgID)
	if err != nil {
		return err
	}
	if r.Organization != organization {
		return &ValidationError{Field: "resources", Code: "cross_organization", Message: "IRN organization does not match the document organization"}
	}
	canonical, err := ParseIRN(r.String())
	if err != nil {
		return err
	}
	if canonical != r {
		return &ValidationError{Field: "resources", Code: "invalid_irn", Message: "IRN fields are not canonical"}
	}
	return nil
}

// ResourceRef converts an exact IRN into W1's typed canonical resource.
func (r IRN) ResourceRef(orgID string) (authz.ResourceRef, error) {
	if r.WholeType {
		return authz.ResourceRef{}, &ValidationError{Field: "resources", Code: "invalid_selection", Message: "whole-type IRN has no exact OpenFGA object"}
	}
	if err := r.ValidateForOrg(orgID); err != nil {
		return authz.ResourceRef{}, err
	}
	ref := authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: r.ResourceType, ID: r.ResourceID}
	if _, err := ref.OpenFGAObject(); err != nil {
		return authz.ResourceRef{}, &ValidationError{Field: "resources", Code: "invalid_irn", Message: err.Error()}
	}
	return ref, nil
}

func organizationToken(orgID string) (string, error) {
	if !strings.HasPrefix(orgID, "org:") || strings.Count(orgID, ":") != 1 {
		return "", &ValidationError{Field: "orgId", Code: "invalid_org", Message: "organization ID must use org:<id>"}
	}
	organization := strings.TrimPrefix(orgID, "org:")
	if organization == "*" || !validCanonicalID(organization, false) {
		return "", &ValidationError{Field: "orgId", Code: "invalid_org", Message: "organization ID is malformed"}
	}
	return organization, nil
}

func validCanonicalID(value string, allowSlash bool) bool {
	if value == "" || len(value) > 512 || !isAlphaNumeric(value[0]) {
		return false
	}
	for index := 0; index < len(value); index++ {
		char := value[index]
		if isAlphaNumeric(char) || char == '-' || char == '_' || char == '.' || char == '=' || allowSlash && char == '/' {
			continue
		}
		return false
	}
	return true
}

func isAlphaNumeric(char byte) bool {
	return char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9'
}
