package main

import (
	"net/http"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"
)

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

func TestExportIAMOperationsDeclareEveryPathParameter(t *testing.T) {
	api := buildAPI()
	for path, item := range api.OpenAPI().Paths {
		if !strings.HasPrefix(path, "/api/v1/tenants/{org}/iam/") {
			continue
		}
		for method, operation := range map[string]*huma.Operation{
			http.MethodGet: item.Get, http.MethodPut: item.Put, http.MethodPost: item.Post,
			http.MethodDelete: item.Delete, http.MethodPatch: item.Patch,
		} {
			if operation == nil {
				continue
			}
			declared := map[string]bool{}
			for _, parameter := range operation.Parameters {
				if parameter.In == "path" {
					declared[parameter.Name] = true
				}
			}
			for _, part := range strings.Split(path, "/") {
				if len(part) < 2 || part[0] != '{' || part[len(part)-1] != '}' {
					continue
				}
				name := strings.TrimSuffix(strings.TrimPrefix(part, "{"), "}")
				if !declared[name] {
					t.Errorf("%s %s does not declare path parameter %q", method, path, name)
				}
			}
		}
	}
}
