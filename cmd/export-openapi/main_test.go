package main

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/config"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/restsurface"
)

// operationSet returns the sorted "METHOD path" list of a huma API's
// rendered OpenAPI document. Operations marked Hidden: true never appear in
// the rendered spec, so they are excluded here by construction — Hidden is
// the supported mechanism for deliberately unpublished routes.
func operationSet(api huma.API) []string {
	var ops []string
	for path, item := range api.OpenAPI().Paths {
		for method, op := range map[string]*huma.Operation{
			"GET": item.Get, "PUT": item.Put, "POST": item.Post,
			"DELETE": item.Delete, "PATCH": item.Patch, "HEAD": item.Head,
			"OPTIONS": item.Options, "TRACE": item.Trace,
		} {
			if op != nil {
				ops = append(ops, method+" "+path)
			}
		}
	}
	sort.Strings(ops)
	return ops
}

// TestExportParityWithLiveWiring asserts the offline-exported spec has a
// path+method set identical to the live wiring (restsurface.Register with
// the config-shaped deps cmd/inari-server passes). Both sides share the
// same registration function, so this guards against buildAPI adding or
// skipping anything and against config scalars changing the route set.
// Deliberate exclusions use huma Hidden: true per operation (see
// internal/restsurface and AGENTS.md).
func TestExportParityWithLiveWiring(t *testing.T) {
	exported := operationSet(buildAPI())

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	_, liveAPI := httpserver.NewRouter(log, nil, nil)
	restsurface.Register(liveAPI, restsurface.Deps{
		IdentityScopes:  []config.ServiceScopes{{Audience: "kubernetes", Scopes: []string{"clusters"}}},
		OIDCIssuerURL:   "https://issuer.example",
		AllowedAPIBases: []string{"https://ghe.example/api/v3"},
	})
	live := operationSet(liveAPI)

	if len(exported) == 0 {
		t.Fatal("exported spec has no operations")
	}
	if len(live) != len(exported) {
		t.Fatalf("operation count drift: exported %d, live %d", len(exported), len(live))
	}
	for i := range live {
		if live[i] != exported[i] {
			t.Fatalf("operation drift at %d: exported %q, live %q", i, exported[i], live[i])
		}
	}
}

// TestExportContainsFullRESTSurface asserts the offline-exported spec covers
// every key module path so inari-api consumers (CLI, TS clients) never see a
// partial contract. The structural guarantee is TestExportParityWithLiveWiring;
// this list is the regression safety net for modules that were historically
// omitted from the exporter.
func TestExportContainsFullRESTSurface(t *testing.T) {
	var buf bytes.Buffer
	if err := run(&buf); err != nil {
		t.Fatal(err)
	}
	if buf.Len() == 0 {
		t.Fatal("exported spec is empty")
	}
	spec := buf.String()
	paths := []string{
		"/api/v1/meta/contracts",
		// Legacy surface (original 12 assertions).
		"/api/v1/tenants",
		"/api/v1/tenants/{org}/clusters",
		"/api/v1/tenants/{org}/catalog",
		"/api/v1/tenants/{org}/instances",
		"/api/v1/tenants/{org}/instances/{id}",
		"/api/v1/tenants/{org}/instances/{id}/rollback",
		"/api/v1/tenants/{org}/instances/{id}/upgrade",
		"/api/v1/tenants/{org}/instances/{id}/diff",
		"/api/v1/tenants/{org}/deploys",
		"/api/v1/tenants/{org}/resource-target-providers",
		"/api/v1/tenants/{org}/resource-targets",
		"/api/v1/tenants/{org}/resource-targets/{id}",
		"/api/v1/tenants/{org}/resource-targets/{id}/grants/{teamId}",
		"/api/v1/tenants/{org}/clusters/{id}/capabilities",
		"/api/v1/tenants/{org}/approvals",
		"/api/v1/tenants/{org}/cloud-accounts",
		"/api/v1/tenants/{org}/notification-endpoints",
		"/api/v1/tenants/{org}/policies",
		"/api/v1/tenants/{org}/zones",
		"/api/v1/admin/catalog/sync",
		"/api/v1/admin/catalog/sources",
		"/api/v1/admin/templates/sources",
		"/api/v1/admin/templates/sync",
		"/api/v1/tenants/{org}/catalog/{source}/{name}",
		"/api/v1/tenants/{org}/catalog/{source}/{name}/pin",
		"/api/v1/tenants/{org}/catalog-visibility/{source}/{name}",
		"/api/v1/admin/catalog/{source}/{name}/visibility",
		"/api/v1/tenants/{org}/clusters/{cluster}/addons/{source}/{name}/adopt",
		// me
		"/api/v1/me/permissions",
		// platform admins (RBAC redesign Phase A)
		"/api/v1/platform/admins",
		"/api/v1/platform/admins/{subject}",
		// auditapi
		"/api/v1/tenants/{org}/audit-events",
		"/api/v1/tenants/{org}/audit-events/export",
		// platformresources
		"/api/v1/tenants/{org}/platform-resources",
		"/api/v1/tenants/{org}/platform-resources/{id}",
		"/api/v1/tenants/{org}/platform-resources/reconcile",
		// scaffold (canonical)
		"/api/v1/tenants/{org}/templates",
		"/api/v1/tenants/{org}/templates/{name}",
		"/api/v1/tenants/{org}/templates/{name}/runs",
		"/api/v1/tenants/{org}/templates/{source}/{name}",
		"/api/v1/tenants/{org}/templates/{source}/{name}/runs",
		"/api/v1/tenants/{org}/scaffold-runs/{runId}",
		"/api/v1/tenants/{org}/scaffold-runs/{runId}/cancel",
		"/api/v1/tenants/{org}/scaffold-runs/{runId}/retry",
		// secretstores
		"/api/v1/tenants/{org}/secret-stores",
		"/api/v1/tenants/{org}/secret-stores/{name}",
		"/api/v1/tenants/{org}/secret-stores/{name}/status",
		// tenancy: rbac + identity brokering + deletion
		"/api/v1/tenants/{org}/rbac",
		"/api/v1/tenants/{org}/rbac/mappings",
		"/api/v1/tenants/{org}/identity/providers",
		"/api/v1/tenants/{org}/identity/providers/{alias}",
		"/api/v1/tenants/{org}/identity/scopes",
		"/api/v1/tenants/{org}/deletion",
		"/api/v1/tenants/{org}/deletion/dependencies",
		// clusterregistry access-info + extensionhost ui surface
		"/api/v1/tenants/{org}/clusters/{id}/access-info",
		"/api/v1/tenants/{org}/extensions/ui",
		"/api/v1/tenants/{org}/extensions/ui/{name}",
		"/api/v1/tenants/{org}/authz/self/extensions",
	}
	for _, p := range paths {
		if !strings.Contains(spec, p+":") {
			t.Errorf("spec missing path %s", p)
		}
	}
}

func TestExportOmitsLegacyCompatibilitySurface(t *testing.T) {
	api := buildAPI()
	for _, path := range []string{
		"/api/v1/tenants/{org}/scaffolds",
		"/api/v1/tenants/{org}/scaffolds/{runId}",
		"/api/v1/tenants/{org}/identity/provider",
		"/api/v1/tenants/{org}/identity/provider/domains",
		"/api/v1/tenants/{org}/identity/provider/secret:rotate",
		"/api/v1/tenants/{org}/audit",
		"/api/v1/tenants/{org}/audit/export",
	} {
		if item := api.OpenAPI().Paths[path]; item != nil {
			t.Errorf("legacy compatibility path is exported: %s", path)
		}
	}
}

func TestExportDuplicateResourceResponses(t *testing.T) {
	api := buildAPI()
	for _, path := range []string{
		"/api/v1/tenants",
		"/api/v1/tenants/{org}/cluster-sets",
	} {
		item := api.OpenAPI().Paths[path]
		if item == nil || item.Post == nil {
			t.Errorf("POST %s is not exported", path)
			continue
		}
		if item.Post.Responses["409"] == nil {
			t.Errorf("POST %s does not document duplicate-resource 409", path)
		}
	}
}

func TestExportMalformedInputResponses(t *testing.T) {
	api := buildAPI()
	for _, tc := range []struct {
		method   string
		path     string
		statuses []string
	}{
		{method: "GET", path: "/api/v1/tenants/{org}/approvals/{id}", statuses: []string{"400", "404"}},
		{method: "POST", path: "/api/v1/tenants/{org}/approvals/{id}/decide", statuses: []string{"400", "404"}},
		{method: "POST", path: "/api/v1/tenants/{org}/approvals/{id}/cancel", statuses: []string{"400", "404"}},
		{method: "GET", path: "/api/v1/tenants/{org}/audit-events", statuses: []string{"400"}},
		{method: "GET", path: "/api/v1/tenants/{org}/audit-events/export", statuses: []string{"400"}},
		{method: "POST", path: "/api/v1/tenants", statuses: []string{"400"}},
		{method: "PATCH", path: "/api/v1/tenants/{org}", statuses: []string{"400"}},
		{method: "PUT", path: "/api/v1/platform/admins/{subject}", statuses: []string{"400", "404"}},
		{method: "DELETE", path: "/api/v1/platform/admins/{subject}", statuses: []string{"400", "404"}},
		{method: "POST", path: "/api/v1/tenants/{org}/identity/providers", statuses: []string{"400"}},
		{method: "PATCH", path: "/api/v1/tenants/{org}/identity/providers/{alias}", statuses: []string{"400"}},
		{method: "PUT", path: "/api/v1/admin/catalog/{item}/visibility", statuses: []string{"404"}},
		{method: "PUT", path: "/api/v1/admin/catalog/{source}/{name}/visibility", statuses: []string{"404"}},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			item := api.OpenAPI().Paths[tc.path]
			if item == nil {
				t.Fatalf("path is not exported")
			}
			var op *huma.Operation
			switch tc.method {
			case "GET":
				op = item.Get
			case "POST":
				op = item.Post
			case "PUT":
				op = item.Put
			case "PATCH":
				op = item.Patch
			case "DELETE":
				op = item.Delete
			}
			if op == nil {
				t.Fatalf("operation is not exported")
			}
			for _, status := range tc.statuses {
				if op.Responses[status] == nil {
					t.Errorf("%s %s does not document %s", tc.method, tc.path, status)
				}
			}
		})
	}
}

func TestExportCanonicalAuditContract(t *testing.T) {
	api := buildAPI()
	const listPath = "/api/v1/tenants/{org}/audit-events"
	listItem := api.OpenAPI().Paths[listPath]
	if listItem == nil || listItem.Get == nil {
		t.Fatal("canonical audit list operation is not exported")
	}
	parameters := map[string]bool{}
	for _, parameter := range listItem.Get.Parameters {
		if parameter.In == "query" {
			parameters[parameter.Name] = true
		}
	}
	for _, name := range []string{"action", "actor", "objectType", "from", "to", "limit", "cursor"} {
		if !parameters[name] {
			t.Errorf("canonical audit list is missing query parameter %q", name)
		}
	}

	body := responseBodySchema(t, api, http.MethodGet, listPath)
	events := body.Properties["events"]
	if events == nil || events.Items == nil || events.Items.Ref != "#/components/schemas/AuditEvent" {
		t.Errorf("canonical audit events schema = %+v, want AuditEvent array", events)
	}
	if cursor := body.Properties["nextCursor"]; cursor == nil || cursor.Type != "string" {
		t.Errorf("nextCursor schema = %+v, want string", cursor)
	}
	for _, required := range body.Required {
		if required == "nextCursor" {
			t.Error("nextCursor must remain optional")
		}
	}

	const exportPath = "/api/v1/tenants/{org}/audit-events/export"
	exportItem := api.OpenAPI().Paths[exportPath]
	if exportItem == nil || exportItem.Get == nil {
		t.Fatal("canonical audit export operation is not exported")
	}
	exportParameters := map[string]bool{}
	for _, parameter := range exportItem.Get.Parameters {
		if parameter.In == "query" {
			exportParameters[parameter.Name] = true
		}
	}
	for _, name := range []string{"action", "actor", "objectType", "from", "to", "limit"} {
		if !exportParameters[name] {
			t.Errorf("canonical audit export is missing query parameter %q", name)
		}
	}
	if exportParameters["cursor"] {
		t.Error("canonical audit export must not accept keyset cursor")
	}
}

func TestExportCanonicalApprovalAndVisibilityContracts(t *testing.T) {
	api := buildAPI()
	schemas := api.OpenAPI().Components.Schemas.Map()

	assertContract := func(t *testing.T, name string, properties, required, absent []string) *huma.Schema {
		t.Helper()
		schema := schemas[name]
		if schema == nil {
			t.Fatalf("component %q is missing", name)
		}
		for _, property := range properties {
			if schema.Properties[property] == nil {
				t.Errorf("%s is missing property %q", name, property)
			}
		}
		requiredSet := map[string]bool{}
		for _, property := range schema.Required {
			requiredSet[property] = true
		}
		for _, property := range required {
			if !requiredSet[property] {
				t.Errorf("%s property %q must be required", name, property)
			}
		}
		for _, property := range absent {
			if schema.Properties[property] != nil {
				t.Errorf("%s contains legacy UI-only property %q", name, property)
			}
		}
		return schema
	}

	approval := assertContract(t, "ApprovalConfig",
		[]string{"defaultPolicy", "approvalTtl", "thresholds", "approverGroups", "autoApprove"},
		[]string{"defaultPolicy", "approvalTtl"},
		[]string{"action", "approvalsRequired", "autoApproveRules", "orgId", "updatedBy", "updatedAt"})
	for _, property := range []string{"thresholds", "approverGroups", "autoApprove"} {
		if slices.Contains(approval.Required, property) {
			t.Errorf("ApprovalConfig property %q must remain optional", property)
		}
	}
	if approval.Properties["thresholds"].Items.Ref != "#/components/schemas/ApprovalThreshold" {
		t.Errorf("approval thresholds must use ApprovalThreshold, got %+v", approval.Properties["thresholds"].Items)
	}
	if approval.Properties["approverGroups"].Items.Ref != "#/components/schemas/ApproverGroup" {
		t.Errorf("approval groups must use ApproverGroup, got %+v", approval.Properties["approverGroups"].Items)
	}
	if approval.Properties["autoApprove"].Items.Ref != "#/components/schemas/AutoApproveRule" {
		t.Errorf("autoApprove must use AutoApproveRule, got %+v", approval.Properties["autoApprove"].Items)
	}
	assertContract(t, "ApprovalThreshold",
		[]string{"kind", "gt", "policy"}, []string{"kind", "gt", "policy"},
		[]string{"action", "approvalsRequired"})
	assertContract(t, "ApproverGroup",
		[]string{"name", "subjects"}, []string{"name", "subjects"}, nil)
	assertContract(t, "AutoApproveRule",
		[]string{"kind", "itemIds"}, []string{"kind", "itemIds"},
		[]string{"action", "condition"})

	const approvalPath = "/api/v1/tenants/{org}/approval-config"
	output := responseBodySchema(t, api, http.MethodGet, approvalPath)
	if output.Properties["config"].Ref != "#/components/schemas/ApprovalConfig" {
		t.Errorf("approval GET config = %+v, want ApprovalConfig", output.Properties["config"])
	}
	assertContract(t, "ConfigOutputBody",
		[]string{"config", "orgId", "updatedAt"}, []string{"config", "orgId", "updatedAt"},
		[]string{"updatedBy", "rules"})
	if !output.Properties["updatedAt"].Nullable {
		t.Error("approval updatedAt must remain nullable when built-in defaults apply")
	}
	input := requestBodySchema(t, api, http.MethodPut, approvalPath)
	assertContract(t, "UpdateConfigInputBody", []string{"config"}, []string{"config"},
		[]string{"defaultPolicy", "approvalTtl", "thresholds", "approverGroups", "autoApprove", "autoApproveRules", "orgId", "updatedBy", "updatedAt"})
	if input.Properties["config"].Ref != "#/components/schemas/ApprovalConfig" {
		t.Errorf("approval PUT config = %+v, want nested ApprovalConfig", input.Properties["config"])
	}

	const visibilityPath = "/api/v1/tenants/{org}/catalog-visibility"
	visibility := responseBodySchema(t, api, http.MethodGet, visibilityPath)
	assertContract(t, "ListOrgVisibilityOutputBody", []string{"items"}, []string{"items"}, []string{"rules"})
	if visibility.Properties["items"].Items.Ref != "#/components/schemas/OrgVisibilityEntry" {
		t.Errorf("visibility items = %+v, want OrgVisibilityEntry array", visibility.Properties["items"].Items)
	}
	assertContract(t, "OrgVisibilityEntry",
		[]string{"itemId", "name", "displayName", "visible", "orgHidden", "platformHidden"},
		[]string{"itemId", "name", "displayName", "visible", "orgHidden", "platformHidden"},
		[]string{"itemName", "updatedBy", "updatedAt"})
}

func requestBodySchema(t *testing.T, api huma.API, method, path string) *huma.Schema {
	t.Helper()
	item := api.OpenAPI().Paths[path]
	if item == nil {
		t.Fatalf("path %s is not exported", path)
	}
	var op *huma.Operation
	switch method {
	case http.MethodPut:
		op = item.Put
	default:
		t.Fatalf("unsupported method %s", method)
	}
	if op == nil || op.RequestBody == nil {
		t.Fatalf("%s %s has no request body", method, path)
	}
	media := op.RequestBody.Content["application/json"]
	if media == nil || media.Schema == nil {
		t.Fatalf("%s %s has no JSON request schema", method, path)
	}
	return resolveComponentSchema(t, api, media.Schema.Ref)
}

func resolveComponentSchema(t *testing.T, api huma.API, ref string) *huma.Schema {
	t.Helper()
	const componentPrefix = "#/components/schemas/"
	name := strings.TrimPrefix(ref, componentPrefix)
	if name == ref {
		t.Fatalf("schema ref = %q, want component reference", ref)
	}
	schema := api.OpenAPI().Components.Schemas.Map()[name]
	if schema == nil {
		t.Fatalf("response component %q is missing", name)
	}
	return schema
}

func responseBodySchema(t *testing.T, api huma.API, method, path string) *huma.Schema {
	t.Helper()
	item := api.OpenAPI().Paths[path]
	if item == nil {
		t.Fatalf("path %s is not exported", path)
	}
	var op *huma.Operation
	switch method {
	case http.MethodGet:
		op = item.Get
	case http.MethodPut:
		op = item.Put
	default:
		t.Fatalf("unsupported method %s", method)
	}
	if op == nil {
		t.Fatalf("%s %s is not exported", method, path)
	}
	response := op.Responses["200"]
	if response == nil {
		t.Fatalf("%s %s has no 200 response", method, path)
	}
	media := response.Content["application/json"]
	if media == nil || media.Schema == nil {
		t.Fatalf("%s %s has no 200 JSON schema", method, path)
	}
	const componentPrefix = "#/components/schemas/"
	name := strings.TrimPrefix(media.Schema.Ref, componentPrefix)
	if name == media.Schema.Ref {
		t.Fatalf("%s %s response schema ref = %q, want component reference", method, path, media.Schema.Ref)
	}
	body := api.OpenAPI().Components.Schemas.Map()[name]
	if body == nil {
		t.Fatalf("%s %s response component %q is missing", method, path, name)
	}
	return body
}
