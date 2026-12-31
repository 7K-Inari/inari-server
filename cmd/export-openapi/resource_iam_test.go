package main

import "testing"

func TestExportResourceIAMSchemaNamesAreNamespacedAndComplete(t *testing.T) {
	schemas := buildAPI().OpenAPI().Components.Schemas.Map()
	for _, name := range []string{
		"IAMPolicy",
		"IAMRole",
		"IAMRoleBinding",
		"IAMResourcePolicy",
		"IAMPlan",
		"IAMExplanation",
		"IAMEffectivePage",
		"IAMProjectionStatus",
		"IAMClusterAccessGrant",
		"AuthzResourceRef",
	} {
		if schemas[name] == nil {
			t.Errorf("resource IAM schema %q is missing", name)
		}
	}
}
