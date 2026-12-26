package agentfleet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	agentv1 "github.com/7K-Inari/inari-api/gen/go/inari/agent/v1"
	"github.com/7K-Inari/inari-api/gen/go/inari/agent/v1/agentv1connect"
)

// CanaryOptions contains non-secret chart configuration. Persona and control
// secrets are supplied separately through files/environment.
type CanaryOptions struct {
	APIBase            string
	AgentControlPlane  string
	KeycloakURL        string
	TenantSlug         string
	TenantID           string
	RunID              string
	ChartPath          string
	AgentRepository    string
	AgentTag           string
	ObserverRepository string
	ObserverTag        string
	ESOSecretStore     string
	PersonaPassword    string
	ControlTokenFile   string
	HTTPClient         *http.Client
}

type canaryRecord struct {
	ClusterID string
	Token     string
}

// RunCanaryAndCapture proves the real released-agent registration path before
// starting the observer. Cleanup always runs before this function returns.
func RunCanaryAndCapture(ctx context.Context, opts CanaryOptions) (raw CapturedShape, summary ShapeSummary, err error) {
	if opts.PersonaPassword == "" || opts.ControlTokenFile == "" || opts.ChartPath == "" {
		return CapturedShape{}, ShapeSummary{}, errors.New("agentfleet: canary secret files/chart path are required")
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	record, err := createCanaryCluster(ctx, client, opts)
	if err != nil {
		return CapturedShape{}, ShapeSummary{}, err
	}
	namespace := opts.RunID + "-canary"
	defer func() {
		helmErr := exec.CommandContext(context.Background(), "helm", "uninstall", "agentfleet-canary", "--namespace", namespace).Run()
		decommissionErr := decommissionCanaryCluster(context.Background(), client, opts, record.ClusterID)
		namespaceErr := exec.CommandContext(context.Background(), "kubectl", "delete", "namespace", namespace, "--ignore-not-found").Run()
		if cleanupErr := errors.Join(helmErr, decommissionErr, namespaceErr); cleanupErr != nil {
			raw, summary = CapturedShape{}, ShapeSummary{}
			err = errors.Join(err, cleanupErr)
		}
	}()
	workDir, err := os.MkdirTemp("", "agentfleet-canary-")
	if err != nil {
		return CapturedShape{}, ShapeSummary{}, err
	}
	defer func() { _ = os.RemoveAll(workDir) }()
	secretValues := filepath.Join(workDir, "secret-values.yaml")
	publicValues := filepath.Join(workDir, "values.yaml")
	if err := os.WriteFile(secretValues, []byte("config:\n  registrationToken: "+strconv.Quote(record.Token)+"\n"), 0o600); err != nil {
		return CapturedShape{}, ShapeSummary{}, err
	}
	if err := os.WriteFile(publicValues, []byte(canaryValues(opts, namespace, record.ClusterID, opts.AgentRepository, opts.AgentTag, false)), 0o600); err != nil {
		return CapturedShape{}, ShapeSummary{}, err
	}
	if err := helmUpgrade(ctx, opts.ChartPath, namespace, publicValues, secretValues); err != nil {
		return CapturedShape{}, ShapeSummary{}, err
	}
	if err := ensureCanaryPullSecrets(ctx, namespace); err != nil {
		return CapturedShape{}, ShapeSummary{}, err
	}
	if err := ensureCanaryRegistrationLocality(ctx, namespace); err != nil {
		return CapturedShape{}, ShapeSummary{}, err
	}
	if err := awaitCanary(ctx, namespace); err != nil {
		return CapturedShape{}, ShapeSummary{}, err
	}
	if err := replayRegistrationToken(ctx, client, opts, record.Token); err != nil {
		return CapturedShape{}, ShapeSummary{}, err
	}
	if err := applyNamespacedFileInNamespace(ctx, namespace, "secret", "agentfleet-control", "token", opts.ControlTokenFile); err != nil {
		return CapturedShape{}, ShapeSummary{}, err
	}
	if err := os.WriteFile(publicValues, []byte(canaryValues(opts, namespace, record.ClusterID, opts.ObserverRepository, opts.ObserverTag, true)), 0o600); err != nil {
		return CapturedShape{}, ShapeSummary{}, err
	}
	if err := helmUpgrade(ctx, opts.ChartPath, namespace, publicValues, secretValues); err != nil {
		return CapturedShape{}, ShapeSummary{}, err
	}
	if err := ensureCanaryPullSecrets(ctx, namespace); err != nil {
		return CapturedShape{}, ShapeSummary{}, err
	}
	if err := ensureCanaryObserverArguments(ctx, opts, namespace); err != nil {
		return CapturedShape{}, ShapeSummary{}, err
	}
	if err := awaitCanary(ctx, namespace); err != nil {
		return CapturedShape{}, ShapeSummary{}, err
	}
	return fetchCanaryShape(ctx, client, opts, namespace)
}

func createCanaryCluster(ctx context.Context, client *http.Client, opts CanaryOptions) (canaryRecord, error) {
	token, err := canaryAccessToken(ctx, client, opts)
	if err != nil {
		return canaryRecord{}, err
	}
	createURL := strings.TrimRight(opts.APIBase, "/") + "/api/v1/tenants/" + url.PathEscape(opts.TenantSlug) + "/clusters"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, createURL, strings.NewReader(`{"name":`+strconv.Quote(opts.RunID+"-canary")+`}`))
	if err != nil {
		return canaryRecord{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	var created struct {
		Cluster struct {
			ID string `json:"id"`
		} `json:"cluster"`
	}
	if err := doCanaryJSON(client, req, &created); err != nil {
		return canaryRecord{}, err
	}
	tokenURL := createURL + "/" + url.PathEscape(created.Cluster.ID) + "/tokens"
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, nil)
	if err != nil {
		return canaryRecord{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	var issued struct {
		Token string `json:"token"`
	}
	if err := doCanaryJSON(client, req, &issued); err != nil || issued.Token == "" {
		issueErr := errors.New("agentfleet: registration token issuance failed")
		cleanupErr := decommissionCanaryCluster(context.Background(), client, opts, created.Cluster.ID)
		return canaryRecord{}, errors.Join(issueErr, cleanupErr)
	}
	return canaryRecord{ClusterID: created.Cluster.ID, Token: issued.Token}, nil
}

func canaryAccessToken(ctx context.Context, client *http.Client, opts CanaryOptions) (string, error) {
	form := url.Values{
		"grant_type": {"password"}, "client_id": {"inari-server"},
		"username": {"dev-admin"}, "password": {opts.PersonaPassword}, "scope": {"openid organization:*"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(opts.KeycloakURL, "/")+"/realms/inari/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", errors.New("agentfleet: persona login failed")
	}
	var body struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || body.AccessToken == "" {
		return "", errors.New("agentfleet: invalid persona token response")
	}
	return body.AccessToken, nil
}

func doCanaryJSON(client *http.Client, req *http.Request, out any) error {
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("agentfleet: canary API returned HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func decommissionCanaryCluster(ctx context.Context, client *http.Client, opts CanaryOptions, clusterID string) error {
	token, err := canaryAccessToken(ctx, client, opts)
	if err != nil {
		return err
	}
	endpoint := strings.TrimRight(opts.APIBase, "/") + "/api/v1/tenants/" + url.PathEscape(opts.TenantSlug) + "/clusters/" + url.PathEscape(clusterID) + "/decommission"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(`{}`))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("agentfleet: canary decommission returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func canaryAgentControlPlane(opts CanaryOptions) string {
	if opts.AgentControlPlane != "" {
		return opts.AgentControlPlane
	}
	return "https://" + ExpectedAgentIngress
}

func canaryValues(opts CanaryOptions, namespace, clusterID, repository, tag string, observer bool) string {
	controlPlane := canaryAgentControlPlane(opts)
	extra := ""
	if observer {
		extra = `extraEnv:
  - name: AGENTFLEET_MODE
    value: "shape"
  - name: AGENTFLEET_CONTROL_TOKEN
    valueFrom:
      secretKeyRef:
        name: agentfleet-control
        key: token
`
	}
	return fmt.Sprintf(`namespace: %s
namespaceCreate: true
image:
  repository: %s
  tag: %s
  pullPolicy: IfNotPresent
replicas: 1
discovery:
  name: %s-discovery
config:
  tenantID: %s
  controlPlane: %s
  helmNamespaces: %s
oidcSecret:
  create: true
  name: inari-agent-oidc-client
  key: client-secret
  secretStore: %s
  secretStoreKind: ClusterSecretStore
  remotePath: inari/clusters/%s/oidc-client-secret
kubectlTunnel:
  enabled: false
%s`, namespace, repository, tag, namespace, opts.TenantID, controlPlane, namespace, opts.ESOSecretStore, strings.TrimPrefix(clusterID, "cluster:"), extra)
}

func helmUpgrade(ctx context.Context, chartPath, namespace string, valueFiles ...string) error {
	args := []string{"upgrade", "--install", "agentfleet-canary", chartPath, "--namespace", namespace, "--create-namespace"}
	for _, file := range valueFiles {
		args = append(args, "--values", file)
	}
	output, err := exec.CommandContext(ctx, "helm", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("agentfleet: helm canary failed: %w", err)
	}
	_ = output // Never print values or registration material.
	return nil
}

func awaitCanary(ctx context.Context, namespace string) error {
	if output, err := exec.CommandContext(ctx, "kubectl", "--namespace", namespace, "rollout", "status", "deployment/inari-agent", "--timeout=3m").CombinedOutput(); err != nil {
		return fmt.Errorf("agentfleet: canary rollout failed: %w (%s)", err, bytes.TrimSpace(output))
	}
	for _, object := range []string{"configmap/inari-agent-registration", "secret/inari-agent-oidc-client"} {
		if err := exec.CommandContext(ctx, "kubectl", "--namespace", namespace, "get", object).Run(); err != nil {
			return fmt.Errorf("agentfleet: canary %s missing", object)
		}
	}
	return nil
}

func replayRegistrationToken(ctx context.Context, client *http.Client, opts CanaryOptions, token string) error {
	registrar := agentv1connect.NewRegistrationServiceClient(connect.NewClient(connecthttp.NewTransport(client, strings.TrimRight(canaryAgentControlPlane(opts), "/"))))
	_, err := registrar.RegisterCluster(ctx, &agentv1.RegisterClusterRequest{RegistrationToken: token, AgentVersion: "agentfleet-replay-check", ContractVersion: "inari.agent.v1"})
	if err == nil {
		return errors.New("agentfleet: one-time registration token replay succeeded")
	}
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		return fmt.Errorf("agentfleet: registration replay was not conclusively rejected: %w", err)
	}
	return nil
}

func allocateCanaryLoopbackPort() (int, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		return 0, err
	}
	return port, nil
}

func fetchCanaryShape(ctx context.Context, client *http.Client, opts CanaryOptions, namespace string) (CapturedShape, ShapeSummary, error) {
	podBytes, err := exec.CommandContext(ctx, "kubectl", "--namespace", namespace, "get", "pods", "-l", "app.kubernetes.io/name=inari-agent", "-o", "json").Output()
	if err != nil {
		return CapturedShape{}, ShapeSummary{}, err
	}
	podName, err := canaryObserverPodName(podBytes, opts.ObserverRepository+":"+opts.ObserverTag)
	if err != nil {
		return CapturedShape{}, ShapeSummary{}, err
	}
	portNumber, err := allocateCanaryLoopbackPort()
	if err != nil {
		return CapturedShape{}, ShapeSummary{}, fmt.Errorf("agentfleet: allocate shape loopback port: %w", err)
	}
	portCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var portOutput bytes.Buffer
	port := exec.CommandContext(portCtx, "kubectl", "--address", "127.0.0.1", "--namespace", namespace, "port-forward", "pod/"+podName, fmt.Sprintf("%d:8080", portNumber))
	port.Stdout = &portOutput
	port.Stderr = &portOutput
	if err := port.Start(); err != nil {
		return CapturedShape{}, ShapeSummary{}, err
	}
	forwardWait := make(chan struct{})
	var forwardErr error
	go func() {
		forwardErr = port.Wait()
		close(forwardWait)
	}()
	forwardExited := false
	defer func() {
		_ = port.Process.Kill()
		if !forwardExited {
			<-forwardWait
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/shape", portNumber), nil)
	if err != nil {
		return CapturedShape{}, ShapeSummary{}, err
	}
	controlToken, err := os.ReadFile(opts.ControlTokenFile)
	if err != nil {
		return CapturedShape{}, ShapeSummary{}, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(controlToken)))
	timeout := time.NewTimer(16 * time.Minute)
	defer timeout.Stop()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		resp, requestErr := client.Do(req)
		if requestErr == nil {
			if resp.StatusCode == http.StatusOK {
				var body struct {
					Shape   CapturedShape `json:"shape"`
					Summary ShapeSummary  `json:"summary"`
				}
				decodeErr := json.NewDecoder(resp.Body).Decode(&body)
				_ = resp.Body.Close()
				if decodeErr != nil {
					return CapturedShape{}, ShapeSummary{}, decodeErr
				}
				return body.Shape, body.Summary, nil
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusConflict {
				return CapturedShape{}, ShapeSummary{}, fmt.Errorf("agentfleet: shape endpoint returned HTTP %d", resp.StatusCode)
			}
		}
		select {
		case <-forwardWait:
			forwardExited = true
			return CapturedShape{}, ShapeSummary{}, fmt.Errorf("agentfleet: shape port-forward stopped: %v (%s)", forwardErr, bytes.TrimSpace(portOutput.Bytes()))
		case <-ctx.Done():
			return CapturedShape{}, ShapeSummary{}, ctx.Err()
		case <-timeout.C:
			return CapturedShape{}, ShapeSummary{}, errors.New("agentfleet: timed out waiting for the 15-minute shape capture")
		case <-ticker.C:
		}
	}
}
