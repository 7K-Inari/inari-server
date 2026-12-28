package metrics

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"connectrpc.com/connect/v2"
	agentv1connect "github.com/7K-Inari/inari-api/gen/go/inari/agent/v1/agentv1connect"
	"github.com/7K-Inari/inari-api/gen/go/inari/extensions/v1/extensionsv1connect"
)

func TestNormalizeMethodUsesBoundedOTHER(t *testing.T) {
	for _, method := range []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"} {
		if got := NormalizeMethod(method); got != method {
			t.Errorf("NormalizeMethod(%q) = %q", method, got)
		}
	}
	for _, method := range []string{"TRACE", "CONNECT", "BREW", "get", "", "GET /api/v1/tenants/acme"} {
		if got := NormalizeMethod(method); got != MethodOther {
			t.Errorf("NormalizeMethod(%q) = %q, want _OTHER", method, got)
		}
	}
}

func TestNormalizeRouteNeverReturnsRawIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, raw, pattern, want string
	}{
		{name: "template", raw: "/api/v1/tenants/acme", pattern: "/api/v1/tenants/{org}", want: "/api/v1/tenants/{org}"},
		{name: "unknown", raw: "/api/v1/tenants/acme?token=secret", pattern: "", want: "other"},
		{name: "unknown connect", raw: "/inari.agent.v1.RegistrationService/RawMethod", pattern: "/inari.agent.v1.RegistrationService/*", want: "other"},
		{name: "connect", raw: agentv1connect.RegistrationServiceRegisterClusterProcedure, pattern: "/inari.agent.v1.RegistrationService/*", want: agentv1connect.RegistrationServiceRegisterClusterProcedure},
		{name: "static", raw: "/healthz", pattern: "", want: "/healthz"},
		{name: "extension wildcard", raw: "/api/extensions/acme/raw/path", pattern: "/api/extensions/{name}/*", want: "other"},
	} {
		if got := NormalizeRoute(tc.raw, tc.pattern); got != tc.want {
			t.Errorf("%s: NormalizeRoute = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestConnectProcedureClassificationParity(t *testing.T) {
	for _, procedure := range []string{
		agentv1connect.RegistrationServiceRegisterClusterProcedure,
		agentv1connect.EventStreamServiceConnectProcedure,
		agentv1connect.AgentCredentialsServiceRedeemUserCredentialProcedure,
		extensionsv1connect.AgentGatewayInvokeActionProcedure,
	} {
		if got := NormalizeRoute(procedure, "/service/*"); got != procedure {
			t.Errorf("Connect procedure %s normalized to %q", procedure, got)
		}
	}
}

func TestNormalizeHTTPOutcomeBoundaries(t *testing.T) {
	if _, ok := normalizeHTTPStatus(http.StatusMethodNotAllowed); ok {
		t.Error("405 must omit the numeric status attribute")
	}
	for _, tc := range []struct {
		status    int
		result    string
		errorType string
	}{
		{status: 204, result: "success", errorType: "none"},
		{status: 405, result: "quality", errorType: "none"},
		{status: 429, result: "saturation", errorType: "none"},
		{status: 500, result: "error", errorType: "internal"},
		{status: 503, result: "error", errorType: "unavailable"},
		{status: 599, result: "error", errorType: "other"},
	} {
		got := classifyHTTPOutcome(tc.status, nil, nil)
		if got.result != tc.result || got.errorType != tc.errorType {
			t.Errorf("status %d outcome = %+v, want %s/%s", tc.status, got, tc.result, tc.errorType)
		}
	}
	if got := classifyHTTPOutcome(200, nil, context.Canceled); got.result != "client_canceled" || got.errorType != "canceled" {
		t.Errorf("cancellation outcome = %+v", got)
	}
	for _, tc := range []struct {
		code      connect.Code
		result    string
		errorType string
	}{
		{code: connect.CodeInvalidArgument, result: "quality", errorType: "none"},
		{code: connect.CodeResourceExhausted, result: "saturation", errorType: "none"},
		{code: connect.CodeCanceled, result: "client_canceled", errorType: "canceled"},
		{code: connect.CodeDeadlineExceeded, result: "error", errorType: "deadline_exceeded"},
		{code: connect.CodeUnavailable, result: "error", errorType: "unavailable"},
		{code: connect.CodeInternal, result: "error", errorType: "internal"},
		{code: connect.CodeUnimplemented, result: "error", errorType: "other"},
	} {
		got, ok := outcomeFromConnectError(connect.NewError(tc.code, "raw error must not become a label"))
		if !ok || got.result != tc.result || got.errorType != tc.errorType {
			t.Errorf("Connect %s outcome = %+v, %v; want %s/%s", tc.code, got, ok, tc.result, tc.errorType)
		}
	}
	if got := classifyHTTPOutcome(200, nil, errors.New("raw error")); got.result != "success" {
		t.Errorf("untyped context error must not replace HTTP outcome: %+v", got)
	}
}

func TestNormalizeAgentOutcomeAllowlist(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		result string
		reason string
	}{
		{name: "success", result: "success", reason: "none"},
		{name: "invalid", err: connect.NewError(connect.CodeInvalidArgument, "raw"), result: "error", reason: "invalid"},
		{name: "unauthenticated", err: connect.NewError(connect.CodeUnauthenticated, "raw"), result: "error", reason: "unauthenticated"},
		{name: "permission", err: connect.NewError(connect.CodePermissionDenied, "raw"), result: "error", reason: "permission_denied"},
		{name: "not found", err: connect.NewError(connect.CodeNotFound, "raw"), result: "error", reason: "not_found"},
		{name: "conflict", err: connect.NewError(connect.CodeFailedPrecondition, "raw"), result: "error", reason: "conflict"},
		{name: "deadline", err: context.DeadlineExceeded, result: "error", reason: "deadline_exceeded"},
		{name: "unavailable", err: connect.NewError(connect.CodeUnavailable, "raw"), result: "error", reason: "unavailable"},
		{name: "canceled", err: context.Canceled, result: "error", reason: "canceled"},
		{name: "internal", err: connect.NewError(connect.CodeInternal, "raw"), result: "error", reason: "internal"},
		{name: "other", err: errors.New("raw"), result: "error", reason: "other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, reason := normalizeAgentOutcome(tc.err)
			if result != tc.result || reason != tc.reason {
				t.Errorf("outcome = %s/%s, want %s/%s", result, reason, tc.result, tc.reason)
			}
		})
	}
}

func FuzzNormalizeMethodAndRoute(f *testing.F) {
	for _, seed := range []string{"GET", "TRACE", "BREW", "/api/v1/tenants/acme?token=secret", "org=acme", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		method := NormalizeMethod(raw)
		if _, ok := canonicalHTTPMethods[method]; !ok && method != MethodOther {
			t.Fatalf("method %q normalized to unbounded %q", raw, method)
		}
		if method == raw {
			if _, ok := canonicalHTTPMethods[raw]; !ok {
				t.Fatalf("raw noncanonical method %q was retained", raw)
			}
		}
		route := NormalizeRoute(raw, raw)
		if _, ok := allowedHTTPRoutes[route]; !ok && route != "other" {
			t.Fatalf("route %q normalized to unbounded %q", raw, route)
		}
	})
}
