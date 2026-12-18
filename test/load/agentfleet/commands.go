package agentfleet

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	agentv1 "github.com/7K-Inari/inari-api/gen/go/inari/agent/v1"
	"github.com/7K-Inari/inari-api/gen/go/inari/extensions/v1/extensionsv1connect"
	"github.com/7K-Inari/inari-server/internal/agentgateway"
)

// ExtensionInvoker drives the real extension OAuth2 and generated RPC path.
type ExtensionInvoker struct {
	Endpoint     string
	TokenURL     string
	OrgID        string
	ClientID     string
	ClientSecret string
	HTTPClient   connecthttp.HTTPClient

	mu     sync.Mutex
	client extensionsv1connect.AgentGatewayClient
	token  string
	expiry time.Time
}

type CommandSample struct {
	ClusterID string  `json:"clusterId"`
	LatencyMS float64 `json:"latencyMs"`
	Result    string  `json:"result"`
}

func (i *ExtensionInvoker) Invoke(ctx context.Context, clusterID string) (CommandSample, error) {
	token, err := i.bearer(ctx)
	if err != nil {
		return CommandSample{}, err
	}
	callCtx, info := connect.NewClientContext(ctx)
	info.RequestHeader().Set("Authorization", "Bearer "+token)
	info.RequestHeader().Set(agentgateway.MetadataTenant, i.OrgID)
	info.RequestHeader().Set(agentgateway.MetadataCluster, clusterID)
	start := time.Now()
	ack, err := i.rpc().InvokeAction(callCtx, &agentv1.InvokeAction{Action: "load-sync"})
	if err != nil {
		return CommandSample{}, err
	}
	if ack == nil {
		return CommandSample{}, errors.New("agentfleet: extension returned an empty ACK")
	}
	return CommandSample{ClusterID: clusterID, LatencyMS: float64(time.Since(start)) / float64(time.Millisecond), Result: ack.Result.String()}, nil
}

func (i *ExtensionInvoker) rpc() extensionsv1connect.AgentGatewayClient {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.client == nil {
		httpClient := i.HTTPClient
		if httpClient == nil {
			httpClient = http.DefaultClient
		}
		i.client = extensionsv1connect.NewAgentGatewayClient(connect.NewClient(connecthttp.NewTransport(httpClient, i.Endpoint)))
	}
	return i.client
}

func (i *ExtensionInvoker) bearer(ctx context.Context) (string, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.token != "" && time.Until(i.expiry) > 15*time.Second {
		return i.token, nil
	}
	form := url.Values{"grant_type": {"client_credentials"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, i.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(i.ClientID, i.ClientSecret)
	httpClient := i.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", errors.New("agentfleet: extension token endpoint rejected credentials")
	}
	var body struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || body.AccessToken == "" {
		return "", errors.New("agentfleet: extension token response is invalid")
	}
	i.token = body.AccessToken
	i.expiry = time.Now().Add(time.Duration(body.ExpiresIn) * time.Second)
	return i.token, nil
}

var _ = agentv1.CommandResult_COMMAND_RESULT_APPLIED
