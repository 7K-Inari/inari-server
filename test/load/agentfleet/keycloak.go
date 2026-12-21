package agentfleet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/7K-Inari/inari-server/internal/extensionhost"
	"github.com/7K-Inari/inari-server/internal/tenancy"
)

type KeycloakConfig struct {
	BaseURL       string
	Realm         string
	AdminClientID string
	AdminSecret   string
	ControlPlane  string
}

type Identity struct {
	TenantID     string `json:"tenantId"`
	ClusterID    string `json:"clusterId"`
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"`
	TokenURL     string `json:"tokenUrl"`
	ControlPlane string `json:"controlPlane"`
}

// KeycloakManager is used only by the privileged setup/cleanup process.
type KeycloakManager struct {
	cfg    KeycloakConfig
	admin  *tenancy.KeycloakAdmin
	http   *http.Client
	mu     sync.Mutex
	token  string
	expiry time.Time
}

func NewKeycloakManager(cfg KeycloakConfig) *KeycloakManager {
	return &KeycloakManager{
		cfg: cfg, admin: tenancy.NewKeycloakAdmin(cfg.BaseURL, cfg.Realm, cfg.AdminClientID, cfg.AdminSecret),
		http: &http.Client{Timeout: 15 * time.Second},
	}
}

func (m *KeycloakManager) ProvisionClusters(ctx context.Context, fixture *FleetFixture) ([]Identity, error) {
	if fixture == nil {
		return nil, errors.New("agentfleet: nil Keycloak fixture")
	}
	identities := make([]Identity, 0, len(fixture.Clusters))
	for _, cluster := range fixture.Clusters {
		clientID, err := m.admin.CreateClusterClient(ctx, cluster.ID)
		if err != nil {
			return nil, err
		}
		if err := m.tagClient(ctx, clientID, fixture.Dataset.RunID); err != nil {
			return nil, err
		}
		secret, err := m.admin.ClusterClientSecret(ctx, clientID)
		if err != nil {
			return nil, err
		}
		identities = append(identities, Identity{
			TenantID: cluster.OrgID, ClusterID: cluster.ID, ClientID: clientID,
			ClientSecret: secret,
			TokenURL:     strings.TrimRight(m.cfg.BaseURL, "/") + "/realms/" + m.cfg.Realm + "/protocol/openid-connect/token",
			ControlPlane: m.cfg.ControlPlane,
		})
	}
	return identities, nil
}

func (m *KeycloakManager) ProvisionExtension(ctx context.Context, fixture *FleetFixture) (string, error) {
	spec := extensionhost.ExtensionClientSpec(fixture.Extension.Name, extensionhost.DefaultGatewayAudience)
	secret, err := m.admin.CreateClient(ctx, spec)
	if err != nil {
		return "", err
	}
	if err := m.tagClient(ctx, fixture.Extension.ClientID, fixture.Dataset.RunID); err != nil {
		return "", err
	}
	return secret, nil
}

func (m *KeycloakManager) tagClient(ctx context.Context, clientID, runID string) error {
	representation, err := m.clientRepresentation(ctx, clientID)
	if err != nil {
		return err
	}
	if representation == nil {
		return errors.New("agentfleet: Keycloak client is missing")
	}
	attributes, _ := representation["attributes"].(map[string]any)
	if attributes == nil {
		attributes = map[string]any{}
	}
	attributes["agentfleet_run_id"] = []string{runID}
	attributes["agentfleet_fixture"] = []string{"agentfleet"}
	representation["attributes"] = attributes
	_, err = m.request(ctx, http.MethodPut, "/clients/"+representation["id"].(string), representation)
	return err
}

func (m *KeycloakManager) DeleteClient(ctx context.Context, clientID string) error {
	representation, err := m.clientRepresentation(ctx, clientID)
	if err != nil {
		return err
	}
	if representation == nil {
		return nil
	}
	_, err = m.request(ctx, http.MethodDelete, "/clients/"+representation["id"].(string), nil)
	return err
}

func (m *KeycloakManager) clientRepresentation(ctx context.Context, clientID string) (map[string]any, error) {
	raw, err := m.request(ctx, http.MethodGet, "/clients?clientId="+url.QueryEscape(clientID), nil)
	if err != nil {
		return nil, err
	}
	var clients []map[string]any
	if err := json.Unmarshal(raw, &clients); err != nil {
		return nil, errors.New("agentfleet: invalid Keycloak client list")
	}
	if len(clients) == 0 {
		return nil, nil
	}
	if len(clients) != 1 {
		return nil, errors.New("agentfleet: expected exactly one Keycloak client")
	}
	if _, ok := clients[0]["id"].(string); !ok {
		return nil, errors.New("agentfleet: Keycloak client has no UUID")
	}
	return clients[0], nil
}

func (m *KeycloakManager) request(ctx context.Context, method, path string, body any) ([]byte, error) {
	token, err := m.adminToken(ctx)
	if err != nil {
		return nil, err
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method,
		strings.TrimRight(m.cfg.BaseURL, "/")+"/admin/realms/"+m.cfg.Realm+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := m.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("agentfleet: Keycloak admin returned HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 4<<20))
}

func (m *KeycloakManager) adminToken(ctx context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.token != "" && time.Until(m.expiry) > 15*time.Second {
		return m.token, nil
	}
	form := url.Values{"grant_type": {"client_credentials"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(m.cfg.BaseURL, "/")+"/realms/"+m.cfg.Realm+"/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(m.cfg.AdminClientID, m.cfg.AdminSecret)
	resp, err := m.http.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", errors.New("agentfleet: Keycloak admin token request failed")
	}
	var body struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || body.AccessToken == "" {
		return "", errors.New("agentfleet: invalid Keycloak admin token response")
	}
	m.token = body.AccessToken
	m.expiry = time.Now().Add(time.Duration(body.ExpiresIn) * time.Second)
	return m.token, nil
}
