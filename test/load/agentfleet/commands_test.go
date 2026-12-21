package agentfleet

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	agentv1 "github.com/7K-Inari/inari-api/gen/go/inari/agent/v1"
	"github.com/7K-Inari/inari-api/gen/go/inari/extensions/v1/extensionsv1connect"
	"github.com/7K-Inari/inari-server/internal/agentgateway"
)

type fakeExtensionGateway struct {
	extensionsv1connect.UnimplementedAgentGatewayHandler
}

func (fakeExtensionGateway) InvokeAction(ctx context.Context, req *agentv1.InvokeAction) (*agentv1.CommandAck, error) {
	info, _ := connect.CallInfoForServerContext(ctx)
	if info.RequestHeader().Get("Authorization") != "Bearer extension-token" ||
		info.RequestHeader().Get(agentgateway.MetadataTenant) != "org:e2e" ||
		info.RequestHeader().Get(agentgateway.MetadataCluster) != "cluster-1" {
		return nil, connect.Errorf(connect.CodeUnauthenticated, "bad extension routing")
	}
	return &agentv1.CommandAck{CommandId: "server-command-id", Result: agentv1.CommandResult_COMMAND_RESULT_APPLIED}, nil
}

func TestExtensionInvokerUsesOAuth2AndGeneratedRPC(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		clientID, secret, ok := r.BasicAuth()
		if !ok {
			clientID, secret = r.Form.Get("client_id"), r.Form.Get("client_secret")
		}
		if clientID != "ext-e2e-run-load-command" || secret != "mounted-secret" || r.Form.Get("grant_type") != "client_credentials" {
			t.Errorf("invalid extension token request")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"access_token":"extension-token","token_type":"Bearer","expires_in":60}`)
	})
	rpc := connect.NewServer()
	extensionsv1connect.RegisterAgentGatewayHandler(rpc, fakeExtensionGateway{})
	connecthttp.Mount(mux, rpc)
	server := httptest.NewServer(mux)
	defer server.Close()

	invoker := &ExtensionInvoker{
		Endpoint: server.URL, TokenURL: server.URL + "/token", OrgID: "org:e2e",
		ClientID: "ext-e2e-run-load-command", ClientSecret: "mounted-secret",
	}
	sample, err := invoker.Invoke(context.Background(), "cluster-1")
	if err != nil {
		t.Fatal(err)
	}
	if sample.Result != agentv1.CommandResult_COMMAND_RESULT_APPLIED.String() || sample.LatencyMS < 0 || sample.ClusterID != "cluster-1" {
		t.Fatalf("unexpected command sample: %+v", sample)
	}
}
