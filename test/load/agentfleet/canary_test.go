package agentfleet

import (
	"context"
	"net/http"
	"net/http/httptest"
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
			opts := CanaryOptions{APIBase: server.URL}
			err := replayRegistrationToken(context.Background(), server.Client(), opts, "spent-token")
			if (err != nil) != test.wantErr {
				t.Fatalf("replayRegistrationToken error = %v, wantErr=%t", err, test.wantErr)
			}
		})
	}
}
