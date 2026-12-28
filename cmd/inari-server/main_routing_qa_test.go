//nolint:staticcheck // SA1019: x/net/http2 h2c mirrors production stream serving; net/http Protocols h2c hangs connect bidi streams (see internal/stream)
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/go-chi/chi/v5"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	agentv1 "github.com/7K-Inari/inari-api/gen/go/inari/agent/v1"
	"github.com/7K-Inari/inari-api/gen/go/inari/agent/v1/agentv1connect"
	"github.com/7K-Inari/inari-api/gen/go/inari/extensions/v1/extensionsv1connect"
	"github.com/7K-Inari/inari-server/internal/agentgateway"
	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/metrics"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

// QA: exercises the chi + connecthttp.Mount wiring exactly as run() builds
// it in main.go (shared rpcMux, per-service chi prefix routes, separate
// authed server), over a real HTTP server.

type stubRegistration struct {
	agentv1connect.UnimplementedRegistrationServiceHandler
}

func (stubRegistration) RegisterCluster(_ context.Context, req *agentv1.RegisterClusterRequest) (*agentv1.RegisterClusterResponse, error) {
	if req.RegistrationToken == "" {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "registration_token required")
	}
	return &agentv1.RegisterClusterResponse{ClusterId: "c-qa"}, nil
}

type stubExtensionGateway struct {
	extensionsv1connect.UnimplementedAgentGatewayHandler
}

func (stubExtensionGateway) InvokeAction(_ context.Context, req *agentv1.InvokeAction) (*agentv1.CommandAck, error) {
	return &agentv1.CommandAck{CommandId: req.GetCommandId(), Result: agentv1.CommandResult_COMMAND_RESULT_APPLIED}, nil
}

type stubValidator struct{}

func (stubValidator) Validate(_ context.Context, raw string) (*authn.Identity, error) {
	if raw != "good-token" {
		return nil, errors.New("bad token")
	}
	return &authn.Identity{ClusterID: "c-qa"}, nil
}

func newQARouter(observers ...agentgateway.Metrics) http.Handler {
	var observer agentgateway.Metrics
	if len(observers) > 0 {
		observer = observers[0]
	}
	agentRPC := connect.NewServer(metrics.ConnectResultInterceptor(), agentgateway.ObservationInterceptor(observer))
	agentv1connect.RegisterRegistrationServiceHandler(agentRPC, stubRegistration{})
	authedAgentRPC := connect.NewServer(metrics.ConnectResultInterceptor(), agentgateway.ObservationInterceptor(observer), agentgateway.AuthInterceptor(stubValidator{}))
	agentv1connect.RegisterEventStreamServiceHandler(authedAgentRPC, agentv1connect.UnimplementedEventStreamServiceHandler{})
	agentv1connect.RegisterAgentCredentialsServiceHandler(authedAgentRPC, agentv1connect.UnimplementedAgentCredentialsServiceHandler{})
	extensionRPC := connect.NewServer(metrics.ConnectResultInterceptor())
	extensionsv1connect.RegisterAgentGatewayHandler(extensionRPC, stubExtensionGateway{})

	rpcMux := http.NewServeMux()
	connecthttp.Mount(rpcMux, agentRPC)
	connecthttp.Mount(rpcMux, authedAgentRPC)
	connecthttp.Mount(rpcMux, extensionRPC)

	router := chi.NewRouter()
	router.Handle("/"+agentv1connect.RegistrationServiceName+"/*", rpcMux)
	router.Handle("/"+agentv1connect.EventStreamServiceName+"/*", rpcMux)
	router.Handle("/"+agentv1connect.AgentCredentialsServiceName+"/*", rpcMux)
	router.Handle("/"+extensionsv1connect.AgentGatewayName+"/*", rpcMux)
	return metrics.HTTPMiddleware(router)(router)
}

func qaObservationCount(t *testing.T, body, familyName string, wantLabels map[string]string) float64 {
	t.Helper()
	parser := expfmt.NewTextParser(model.LegacyValidation)
	families, err := parser.TextToMetricFamilies(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parse scrape: %v", err)
	}
	family := families[familyName]
	if family == nil {
		t.Fatalf("metric family %s is missing\n%s", familyName, body)
	}
	for _, sample := range family.Metric {
		labels := make(map[string]string, len(sample.Label))
		for _, label := range sample.Label {
			labels[label.GetName()] = label.GetValue()
		}
		matched := true
		for key, want := range wantLabels {
			if labels[key] != want {
				matched = false
				break
			}
		}
		if !matched {
			continue
		}
		switch {
		case sample.Counter != nil:
			return sample.Counter.GetValue()
		case sample.Histogram != nil:
			return float64(sample.Histogram.GetSampleCount())
		default:
			t.Fatalf("%s is not a counter or histogram", familyName)
		}
	}
	t.Fatalf("metric family %s has no sample with labels %v\n%s", familyName, wantLabels, body)
	return 0
}

func TestQAConnectHTTPMetricsNormalizeRouteAndResult(t *testing.T) {
	metricsHandler, shutdown, err := metrics.New(metrics.Config{ServiceName: "inari-server", ServiceVersion: "test", ServiceInstanceID: "connect-qa", DeploymentEnvironment: "ci"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = shutdown(context.Background()) }()
	srv := httptest.NewServer(newQARouter())
	defer srv.Close()
	client := agentv1connect.NewRegistrationServiceClient(
		connect.NewClient(connecthttp.NewTransport(srv.Client(), srv.URL, connecthttp.WithReadMaxBytes(0))))
	if _, err := client.RegisterCluster(context.Background(), &agentv1.RegisterClusterRequest{}); err == nil {
		t.Fatal("invalid registration unexpectedly succeeded")
	}
	if _, err := client.RegisterCluster(context.Background(), &agentv1.RegisterClusterRequest{RegistrationToken: "tok"}); err != nil {
		t.Fatalf("valid registration: %v", err)
	}
	req, _ := http.NewRequest(http.MethodPost,
		srv.URL+"/"+agentv1connect.RegistrationServiceName+"/NoSuchMethod?token=secret",
		strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	rec := httptest.NewRecorder()
	metricsHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		`http_route="/inari.agent.v1.RegistrationService/RegisterCluster"`,
		`result="success"`,
		`result="quality"`,
		`result="error"`,
		`http_route="other"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("Connect metrics missing %q\n%s", want, body)
		}
	}
	for _, forbidden := range []string{"NoSuchMethod", "registrationToken", "secret", "c-qa", "raw error"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("Connect metrics leaked %q\n%s", forbidden, body)
		}
	}
}

func TestQAAgentDomainMetricsThroughMountedRPC(t *testing.T) {
	metricsHandler, shutdown, err := metrics.New(metrics.Config{ServiceName: "inari-server", ServiceVersion: "test", ServiceInstanceID: "domain-qa", DeploymentEnvironment: "ci"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = shutdown(context.Background()) }()
	srv := httptest.NewUnstartedServer(h2c.NewHandler(newQARouter(metrics.AgentGatewayMetrics{}), &http2.Server{}))
	srv.Start()
	defer srv.Close()

	registration := agentv1connect.NewRegistrationServiceClient(
		connect.NewClient(connecthttp.NewTransport(srv.Client(), srv.URL, connecthttp.WithReadMaxBytes(0))))
	if _, err := registration.RegisterCluster(context.Background(), &agentv1.RegisterClusterRequest{}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("invalid registration error = %v, want invalid argument", err)
	}
	if _, err := registration.RegisterCluster(context.Background(), &agentv1.RegisterClusterRequest{RegistrationToken: "tok"}); err != nil {
		t.Fatalf("valid registration: %v", err)
	}

	h2client := &http.Client{Transport: &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}}
	streams := agentv1connect.NewEventStreamServiceClient(
		connect.NewClient(connecthttp.NewTransport(h2client, srv.URL, connecthttp.WithReadMaxBytes(0))))
	stream, err := streams.Connect(context.Background())
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	_ = stream.Send(&agentv1.ConnectRequest{})
	_, err = stream.Receive()
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("stream authentication error = %v, want unauthenticated", err)
	}
	_ = stream.Close()

	rec := httptest.NewRecorder()
	metricsHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, tc := range []struct {
		family string
		labels map[string]string
	}{
		{family: "inari_agent_registration_events_total", labels: map[string]string{"service_name": "inari-server", "operation": "register", "result": "success", "reason": "none"}},
		{family: "inari_agent_registration_duration_seconds", labels: map[string]string{"service_name": "inari-server", "operation": "register", "result": "success", "reason": "none"}},
		{family: "inari_agent_registration_events_total", labels: map[string]string{"service_name": "inari-server", "operation": "register", "result": "error", "reason": "invalid"}},
		{family: "inari_agent_registration_duration_seconds", labels: map[string]string{"service_name": "inari-server", "operation": "register", "result": "error", "reason": "invalid"}},
		{family: "inari_agent_stream_establish_events_total", labels: map[string]string{"service_name": "inari-server", "result": "error", "reason": "unauthenticated"}},
		{family: "inari_agent_stream_establish_duration_seconds", labels: map[string]string{"service_name": "inari-server", "result": "error", "reason": "unauthenticated"}},
	} {
		if got := qaObservationCount(t, body, tc.family, tc.labels); got != 1 {
			t.Errorf("%s with labels %v has observation count %v, want exactly one\n%s", tc.family, tc.labels, got, body)
		}
	}
}

func TestQARoutingUnaryThroughChi(t *testing.T) {
	srv := httptest.NewServer(newQARouter())
	t.Cleanup(srv.Close)

	client := agentv1connect.NewRegistrationServiceClient(
		connect.NewClient(connecthttp.NewTransport(srv.Client(), srv.URL, connecthttp.WithReadMaxBytes(0))))
	resp, err := client.RegisterCluster(context.Background(), &agentv1.RegisterClusterRequest{RegistrationToken: "tok"})
	if err != nil {
		t.Fatalf("unary call through chi mount: %v", err)
	}
	if resp.ClusterId != "c-qa" {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestQARoutingExtensionGatewayThroughChi(t *testing.T) {
	srv := httptest.NewServer(newQARouter())
	t.Cleanup(srv.Close)

	client := extensionsv1connect.NewAgentGatewayClient(
		connect.NewClient(connecthttp.NewTransport(srv.Client(), srv.URL, connecthttp.WithReadMaxBytes(0))))
	ack, err := client.InvokeAction(context.Background(), &agentv1.InvokeAction{CommandId: "command-qa"})
	if err != nil {
		t.Fatalf("extension InvokeAction through chi mount: %v", err)
	}
	if ack.GetCommandId() != "command-qa" || ack.GetResult() != agentv1.CommandResult_COMMAND_RESULT_APPLIED {
		t.Fatalf("unexpected ack: %+v", ack)
	}
}

func TestQARoutingAuthInterceptorFiresThroughChi(t *testing.T) {
	// Bidi streaming requires HTTP/2; serve h2c and dial with an h2c client.
	srv := httptest.NewUnstartedServer(h2c.NewHandler(newQARouter(), &http2.Server{}))
	srv.Start()
	t.Cleanup(srv.Close)
	h2client := &http.Client{Transport: &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}}

	client := agentv1connect.NewEventStreamServiceClient(
		connect.NewClient(connecthttp.NewTransport(h2client, srv.URL, connecthttp.WithReadMaxBytes(0))))

	// No token: the server interceptor must reject before the handler runs.
	stream, err := client.Connect(context.Background())
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer func() { _ = stream.Close() }()
	// The interceptor may reject and close the stream before Send returns.
	// Receive is the authoritative assertion for the Connect error code.
	_ = stream.Send(&agentv1.ConnectRequest{})
	_, err = stream.Receive()
	var connectErr *connect.Error
	if !errors.As(err, &connectErr) || connectErr.Code() != connect.CodeUnauthenticated {
		t.Fatalf("expected unauthenticated, got %v", err)
	}

	// Valid token: the interceptor passes and the unimplemented handler
	// answers — proving identity flows through the mounted chain.
	ctx, info := connect.NewClientContext(context.Background())
	info.RequestHeader().Set("Authorization", "Bearer good-token")
	authed, err := client.Connect(ctx)
	if err != nil {
		t.Fatalf("open authed stream: %v", err)
	}
	defer func() { _ = authed.Close() }()
	_ = authed.Send(&agentv1.ConnectRequest{})
	_, err = authed.Receive()
	var authErr *connect.Error
	if !errors.As(err, &authErr) || authErr.Code() != connect.CodeUnimplemented {
		t.Fatalf("expected unimplemented past the interceptor, got %v", err)
	}
}

func TestQARoutingUnknownMethodIsUnimplementedNotChi404(t *testing.T) {
	srv := httptest.NewServer(newQARouter())
	t.Cleanup(srv.Close)

	req, _ := http.NewRequest(http.MethodPost,
		srv.URL+"/"+agentv1connect.RegistrationServiceName+"/NoSuchMethod",
		strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	if strings.Contains(string(body), "404 page not found") {
		t.Fatalf("chi 404 leaked for unknown procedure: %s", body)
	}
	if !strings.Contains(string(body), "unimplemented") && res.StatusCode == http.StatusNotFound {
		t.Fatalf("expected connect unimplemented response, got %d %s", res.StatusCode, body)
	}
}

func TestQARoutingUnrelatedPathStillChi404(t *testing.T) {
	srv := httptest.NewServer(newQARouter())
	t.Cleanup(srv.Close)

	res, err := srv.Client().Get(srv.URL + "/definitely/not/here")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unrelated path, got %d", res.StatusCode)
	}
}

// TestQAWireCompatRawJSON posts the exact bytes a v1 (or TS) Connect client
// sends — Connect-protocol unary JSON — proving wire compatibility with the
// v2 server independent of the Go client version.
func TestQAWireCompatRawJSON(t *testing.T) {
	srv := httptest.NewServer(newQARouter())
	t.Cleanup(srv.Close)

	req, _ := http.NewRequest(http.MethodPost,
		srv.URL+"/"+agentv1connect.RegistrationServiceName+"/RegisterCluster",
		strings.NewReader(`{"registrationToken":"tok"}`))
	req.Header.Set("Content-Type", "application/json")
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("raw JSON unary call failed: %d %s", res.StatusCode, body)
	}
	if !strings.Contains(string(body), `"clusterId":"c-qa"`) {
		t.Fatalf("unexpected wire response: %s", body)
	}
}
