package agentfleet

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	agentv1 "github.com/7K-Inari/inari-api/gen/go/inari/agent/v1"
	"github.com/7K-Inari/inari-api/gen/go/inari/agent/v1/agentv1connect"
)

type replayRegistrationHandler struct {
	agentv1connect.UnimplementedRegistrationServiceHandler
	err error
}

func (h replayRegistrationHandler) RegisterCluster(context.Context, *agentv1.RegisterClusterRequest) (*agentv1.RegisterClusterResponse, error) {
	if h.err != nil {
		return nil, h.err
	}
	return &agentv1.RegisterClusterResponse{}, nil
}

func TestCanaryValuesUsesAgentControlPlane(t *testing.T) {
	rendered := canaryValues(CanaryOptions{AgentControlPlane: "https://agent.example.org", TenantID: "org:test", ESOSecretStore: "vault-internal"}, "run-canary", "cluster:test", "example/agent", "v1@sha256:digest", false)
	if !strings.Contains(rendered, "controlPlane: https://agent.example.org") {
		t.Fatalf("agent control plane not rendered: %s", rendered)
	}
	if strings.Contains(rendered, "controlPlane: https://inari-e2e.7kgroup.org") {
		t.Fatalf("REST-only host rendered as agent control plane: %s", rendered)
	}
	if !strings.Contains(rendered, "remotePath: inari/clusters/test/oidc-client-secret") {
		t.Fatalf("typed cluster ID was not stripped from Vault path: %s", rendered)
	}
	if strings.Contains(rendered, "remotePath: inari/clusters/cluster:") {
		t.Fatalf("typed cluster ID leaked into Vault path: %s", rendered)
	}
}

func TestAllocateCanaryLoopbackPort(t *testing.T) {
	port, err := allocateCanaryLoopbackPort()
	if err != nil {
		t.Fatal(err)
	}
	if port <= 0 {
		t.Fatalf("allocated port = %d", port)
	}
	listener, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("allocated port is not reusable by the forwarder: %v", err)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestReplayRegistrationTokenRequiresUsedTokenResponse(t *testing.T) {
	for _, test := range []struct {
		name    string
		err     error
		wantErr bool
	}{
		{name: "used", err: connect.NewError(connect.CodeFailedPrecondition, "token used")},
		{name: "transport or internal failure", err: connect.NewError(connect.CodeUnavailable, "unavailable"), wantErr: true},
		{name: "replayed successfully", wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			mux := http.NewServeMux()
			rpc := connect.NewServer()
			agentv1connect.RegisterRegistrationServiceHandler(rpc, replayRegistrationHandler{err: test.err})
			connecthttp.Mount(mux, rpc)
			server := httptest.NewServer(mux)
			defer server.Close()
			// A distinct, unusable REST endpoint proves replay never falls back to
			// the REST-only host instead of the agent Connect gateway.
			opts := CanaryOptions{APIBase: "http://127.0.0.1:1", AgentControlPlane: server.URL}
			err := replayRegistrationToken(context.Background(), server.Client(), opts, "spent-token")
			if (err != nil) != test.wantErr {
				t.Fatalf("replayRegistrationToken error = %v, wantErr=%t", err, test.wantErr)
			}
		})
	}
}
