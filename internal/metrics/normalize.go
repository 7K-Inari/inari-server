package metrics

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"connectrpc.com/connect/v2"
	agentv1connect "github.com/7K-Inari/inari-api/gen/go/inari/agent/v1/agentv1connect"
	"github.com/7K-Inari/inari-api/gen/go/inari/extensions/v1/extensionsv1connect"
)

const MethodOther = "_OTHER"

var canonicalHTTPMethods = map[string]struct{}{
	http.MethodGet: {}, http.MethodPost: {}, http.MethodPut: {}, http.MethodPatch: {},
	http.MethodDelete: {}, http.MethodOptions: {}, http.MethodHead: {},
}

// NormalizeMethod applies the OTel bounded fallback without retaining the raw method.
func NormalizeMethod(method string) string {
	if _, ok := canonicalHTTPMethods[method]; ok {
		return method
	}
	return MethodOther
}

func normalizeAgentOutcome(err error) (result, reason string) {
	if err == nil {
		return "success", "none"
	}
	if errors.Is(err, context.Canceled) {
		return "error", "canceled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "error", "deadline_exceeded"
	}
	switch connect.CodeOf(err) {
	case connect.CodeInvalidArgument, connect.CodeOutOfRange:
		return "error", "invalid"
	case connect.CodeUnauthenticated:
		return "error", "unauthenticated"
	case connect.CodePermissionDenied:
		return "error", "permission_denied"
	case connect.CodeNotFound:
		return "error", "not_found"
	case connect.CodeAlreadyExists, connect.CodeAborted, connect.CodeFailedPrecondition:
		return "error", "conflict"
	case connect.CodeDeadlineExceeded:
		return "error", "deadline_exceeded"
	case connect.CodeUnavailable, connect.CodeResourceExhausted:
		return "error", "unavailable"
	case connect.CodeCanceled:
		return "error", "canceled"
	case connect.CodeInternal, connect.CodeDataLoss:
		return "error", "internal"
	default:
		return "error", "other"
	}
}

var connectProcedures = map[string]string{
	agentv1connect.RegistrationServiceRegisterClusterProcedure:          agentv1connect.RegistrationServiceRegisterClusterProcedure,
	agentv1connect.EventStreamServiceConnectProcedure:                   agentv1connect.EventStreamServiceConnectProcedure,
	agentv1connect.AgentCredentialsServiceRedeemUserCredentialProcedure: agentv1connect.AgentCredentialsServiceRedeemUserCredentialProcedure,
	extensionsv1connect.AgentGatewayInvokeActionProcedure:               extensionsv1connect.AgentGatewayInvokeActionProcedure,
}

// This is the canonical finite route contract. Runtime request paths are only
// looked up here; they are never returned directly.
const canonicalHTTPRoutes = `
/api/v1/admin/catalog/sources
/api/v1/admin/catalog/sync
/api/v1/admin/templates/sources
/api/v1/admin/templates/sync
/api/v1/approvals/inbox
/api/v1/me/permissions
/api/v1/meta/contracts
/api/v1/platform/admins
/api/v1/platform/admins/{subject}
/api/v1/platform/adoption
/api/v1/platform/adoption/dora
/api/v1/platform/adoption/organizations
/api/v1/platform/rice-proposals
/api/v1/platform/rice-proposals/{id}
/api/v1/platform/rice-proposals/{id}/finalize
/api/v1/platform/rice-proposals/{id}/reach
/api/v1/platform/rice-proposals/{id}/revisions
/api/v1/platform/rice-proposals/{id}/scores
/api/v1/platform/feature-flags
/api/v1/platform/feature-flags/{key}
/api/v1/tenants
/api/v1/tenants/{org}
/api/v1/tenants/{org}/adoption
/api/v1/tenants/{org}/adoption/activity-events/login
/api/v1/tenants/{org}/adoption/dora
/api/v1/tenants/{org}/rice-proposals
/api/v1/tenants/{org}/rice-proposals/{id}
/api/v1/tenants/{org}/rice-proposals/{id}/finalize
/api/v1/tenants/{org}/rice-proposals/{id}/reach
/api/v1/tenants/{org}/rice-proposals/{id}/revisions
/api/v1/tenants/{org}/rice-proposals/{id}/scores
/api/v1/tenants/{org}/addons/{id}
/api/v1/tenants/{org}/addons/{id}/enable-prune
/api/v1/tenants/{org}/agent-channels
/api/v1/tenants/{org}/approval-config
/api/v1/tenants/{org}/approvals
/api/v1/tenants/{org}/approvals/{id}
/api/v1/tenants/{org}/approvals/{id}/cancel
/api/v1/tenants/{org}/approvals/{id}/decide
/api/v1/tenants/{org}/audit-events
/api/v1/tenants/{org}/audit-events/export
/api/v1/tenants/{org}/authz/self/extensions
/api/v1/tenants/{org}/bulk/approvals:decide
/api/v1/tenants/{org}/bulk/catalog:pin
/api/v1/tenants/{org}/bulk/clusters:query
/api/v1/tenants/{org}/bulk/policy:assign
/api/v1/tenants/{org}/catalog
/api/v1/tenants/{org}/catalog/{item}
/api/v1/tenants/{org}/catalog/{item}/pin
/api/v1/tenants/{org}/catalog/{source}/{name}
/api/v1/tenants/{org}/catalog/{source}/{name}/pin
/api/v1/tenants/{org}/cloud-accounts
/api/v1/tenants/{org}/cloud-accounts/{id}
/api/v1/tenants/{org}/cloud-accounts/{id}/providerconfig
/api/v1/tenants/{org}/cloud-accounts/{id}/validate
/api/v1/tenants/{org}/cluster-sets
/api/v1/tenants/{org}/cluster-sets/{id}
/api/v1/tenants/{org}/cluster-sets/{id}/channels/{channel}
/api/v1/tenants/{org}/cluster-sets/{id}/members
/api/v1/tenants/{org}/clusters
/api/v1/tenants/{org}/clusters/{cluster}/addons
/api/v1/tenants/{org}/clusters/{cluster}/addons/{catalogItem}/adopt
/api/v1/tenants/{org}/clusters/{cluster}/addons/{source}/{name}/adopt
/api/v1/tenants/{org}/clusters/{id}
/api/v1/tenants/{org}/clusters/{id}/access-grants
/api/v1/tenants/{org}/clusters/{id}/access-grants/{grantId}
/api/v1/tenants/{org}/clusters/{id}/access-grants/{grantId}/confirm
/api/v1/tenants/{org}/clusters/{id}/access-info
/api/v1/tenants/{org}/clusters/{id}/approve
/api/v1/tenants/{org}/clusters/{id}/capabilities
/api/v1/tenants/{org}/clusters/{id}/cordon
/api/v1/tenants/{org}/clusters/{id}/decommission
/api/v1/tenants/{org}/clusters/{id}/feature-flags
/api/v1/tenants/{org}/clusters/{id}/feature-flags/{key}
/api/v1/tenants/{org}/clusters/{id}/kubeconfig
/api/v1/tenants/{org}/clusters/{id}/rebind-baseline
/api/v1/tenants/{org}/clusters/{id}/revoke
/api/v1/tenants/{org}/clusters/{id}/tokens
/api/v1/tenants/{org}/clusters/{id}/tokens/{tokenId}
/api/v1/tenants/{org}/clusters/{id}/uncordon
/api/v1/tenants/{org}/deletion/dependencies
/api/v1/tenants/{org}/deletion:retry
/api/v1/tenants/{org}/deployment-plans
/api/v1/tenants/{org}/deployment-plans/preflight
/api/v1/tenants/{org}/deployment-plans/{id}
/api/v1/tenants/{org}/deploys
/api/v1/tenants/{org}/drift
/api/v1/tenants/{org}/exemptions
/api/v1/tenants/{org}/exemptions/{id}/decide
/api/v1/tenants/{org}/extensions
/api/v1/tenants/{org}/extensions/ui
/api/v1/tenants/{org}/extensions/ui/{name}
/api/v1/tenants/{org}/extensions/{id}
/api/v1/tenants/{org}/extensions/{id}/identity/rotate
/api/v1/tenants/{org}/extensions/{id}/session
/api/v1/tenants/{org}/extensions/{id}/verify
/api/v1/tenants/{org}/git-config
/api/v1/tenants/{org}/git-connections
/api/v1/tenants/{org}/git-connections/{provider}
/api/v1/tenants/{org}/git-connections/{provider}/authorize
/api/v1/tenants/{org}/git-connections/{provider}/callback
/api/v1/tenants/{org}/git-repos
/api/v1/tenants/{org}/git-repos/{id}
/api/v1/tenants/{org}/git-repos/{id}/webhook
/api/v1/tenants/{org}/identity/clients
/api/v1/tenants/{org}/identity/clients/{clientId}
/api/v1/tenants/{org}/identity/clients/{clientId}/scopes
/api/v1/tenants/{org}/identity/clients/{clientId}/secret:rotate
/api/v1/tenants/{org}/identity/providers
/api/v1/tenants/{org}/identity/providers/{alias}
/api/v1/tenants/{org}/identity/scopes
/api/v1/tenants/{org}/iam/apply
/api/v1/tenants/{org}/iam/effective
/api/v1/tenants/{org}/iam/plan
/api/v1/tenants/{org}/iam/policies
/api/v1/tenants/{org}/iam/policies/{name}
/api/v1/tenants/{org}/iam/policies/{name}/clone
/api/v1/tenants/{org}/iam/policies/{name}/versions
/api/v1/tenants/{org}/iam/policies/{name}/versions/{version}
/api/v1/tenants/{org}/iam/reconciliation
/api/v1/tenants/{org}/iam/resource-policies
/api/v1/tenants/{org}/iam/resource-policies/{name}
/api/v1/tenants/{org}/iam/resource-policies/{name}/versions
/api/v1/tenants/{org}/iam/resource-policies/{name}/versions/{version}
/api/v1/tenants/{org}/iam/role-bindings
/api/v1/tenants/{org}/iam/role-bindings/{name}
/api/v1/tenants/{org}/iam/role-bindings/{name}/versions
/api/v1/tenants/{org}/iam/role-bindings/{name}/versions/{version}
/api/v1/tenants/{org}/iam/roles
/api/v1/tenants/{org}/iam/roles/{name}
/api/v1/tenants/{org}/iam/roles/{name}/clone
/api/v1/tenants/{org}/iam/roles/{name}/versions
/api/v1/tenants/{org}/iam/roles/{name}/versions/{version}
/api/v1/tenants/{org}/iam/simulate
/api/v1/tenants/{org}/instances
/api/v1/tenants/{org}/instances/{id}
/api/v1/tenants/{org}/instances/{id}/diff
/api/v1/tenants/{org}/instances/{id}/observability
/api/v1/tenants/{org}/instances/{id}/promote
/api/v1/tenants/{org}/instances/{id}/promotion-policy
/api/v1/tenants/{org}/instances/{id}/promotion/preview
/api/v1/tenants/{org}/instances/{id}/rollback
/api/v1/tenants/{org}/instances/{id}/upgrade
/api/v1/tenants/{org}/instances/{id}/verification
/api/v1/tenants/{org}/instances/{id}/verification/preview
/api/v1/tenants/{org}/instances/{id}/verification/runs
/api/v1/tenants/{org}/instances/{id}/verification/runs/{runId}
/api/v1/tenants/{org}/instances/{id}/verification/runs/{runId}/retry
/api/v1/tenants/{org}/members
/api/v1/tenants/{org}/members/{subject}
/api/v1/tenants/{org}/notification-endpoints
/api/v1/tenants/{org}/notification-endpoints/{id}
/api/v1/tenants/{org}/notification-endpoints/{id}/test
/api/v1/tenants/{org}/platform-resources
/api/v1/tenants/{org}/platform-resources/reconcile
/api/v1/tenants/{org}/platform-resources/{id}
/api/v1/tenants/{org}/policies
/api/v1/tenants/{org}/policies/evaluate
/api/v1/tenants/{org}/policies/{id}
/api/v1/tenants/{org}/policy-packs
/api/v1/tenants/{org}/policy-packs/{id}
/api/v1/tenants/{org}/policy-packs/{id}/assign
/api/v1/tenants/{org}/policy-packs/{id}/assignments
/api/v1/tenants/{org}/policy-packs/{id}/assignments/{assignmentId}
/api/v1/tenants/{org}/resource-target-providers
/api/v1/tenants/{org}/resource-targets
/api/v1/tenants/{org}/resource-targets/{id}
/api/v1/tenants/{org}/rollouts
/api/v1/tenants/{org}/rollouts/{id}
/api/v1/tenants/{org}/rollouts/{id}/resume
/api/v1/tenants/{org}/rollouts/{id}/rollback
/api/v1/tenants/{org}/rollouts/{id}/start
/api/v1/tenants/{org}/rollouts/{id}/stop
/api/v1/tenants/{org}/rollouts/{id}/targets
/api/v1/tenants/{org}/scaffold-runs/{runId}
/api/v1/tenants/{org}/scaffold-runs/{runId}/cancel
/api/v1/tenants/{org}/scaffold-runs/{runId}/retry
/api/v1/tenants/{org}/secret-stores
/api/v1/tenants/{org}/secret-stores/{name}
/api/v1/tenants/{org}/secret-stores/{name}/status
/api/v1/tenants/{org}/teams
/api/v1/tenants/{org}/teams/{team}
/api/v1/tenants/{org}/teams/{team}/members
/api/v1/tenants/{org}/teams/{team}/members/{subject}
/api/v1/tenants/{org}/templates
/api/v1/tenants/{org}/templates/{name}
/api/v1/tenants/{org}/templates/{name}/runs
/api/v1/tenants/{org}/templates/{source}/{name}
/api/v1/tenants/{org}/templates/{source}/{name}/runs
/api/v1/tenants/{org}/verification-environments/{id}/grants
/api/v1/tenants/{org}/verification-environments/{id}/grants/preview
/api/v1/tenants/{org}/verification-environments/{targetId}
/api/v1/tenants/{org}/verification-grants/{id}
/api/v1/tenants/{org}/verification-suites
/api/v1/tenants/{org}/verification-suites/preview
/api/v1/tenants/{org}/zones
/api/v1/tenants/{org}/zones/{id}
/api/v1/tenants/{org}/zones/{id}/decommission
/api/v1/tenants/{org}/zones/{id}/resume
/api/v1/webhooks/git/{provider}
/healthz
/readyz
/metrics
/inari.agent.v1.AgentCredentialsService/RedeemUserCredential
/inari.agent.v1.EventStreamService/Connect
/inari.agent.v1.RegistrationService/RegisterCluster
/inari.extensions.v1.AgentGateway/InvokeAction
/inari.tunnel.v2.TunnelService/Connect
other
`

var allowedHTTPRoutes = func() map[string]struct{} {
	routes := make(map[string]struct{})
	for _, route := range strings.Fields(canonicalHTTPRoutes) {
		routes[route] = struct{}{}
	}
	return routes
}()

// NormalizeRoute returns only a canonical route template or other.
func NormalizeRoute(rawPath, routePattern string) string {
	if procedure, ok := connectProcedures[rawPath]; ok {
		return procedure
	}
	if _, ok := allowedHTTPRoutes[routePattern]; ok {
		return routePattern
	}
	if _, ok := allowedHTTPRoutes[rawPath]; ok && !strings.Contains(rawPath, "{") {
		return rawPath
	}
	return "other"
}

var canonicalHTTPStatuses = map[int]string{
	200: "200", 201: "201", 202: "202", 204: "204",
	400: "400", 401: "401", 403: "403", 404: "404", 409: "409",
	410: "410", 412: "412", 413: "413", 415: "415", 422: "422", 429: "429",
	500: "500", 502: "502", 503: "503", 504: "504",
}

func normalizeHTTPStatus(status int) (string, bool) {
	value, ok := canonicalHTTPStatuses[status]
	return value, ok
}
