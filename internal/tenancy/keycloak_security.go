package tenancy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
)

const MaxAccessTokenLifetimeSeconds = 300

// ValidateRealmSecurity checks the actual realm and every managed-client token
// lifespan. The configured expected value is required to detect drift as well
// as values exceeding the 300-second security ceiling.
func (k *KeycloakAdmin) ValidateRealmSecurity(ctx context.Context, expectedSeconds int) error {
	if expectedSeconds <= 0 || expectedSeconds > MaxAccessTokenLifetimeSeconds {
		return fmt.Errorf("keycloak: expected access token lifespan must be between 1 and %d seconds", MaxAccessTokenLifetimeSeconds)
	}
	resp, err := k.do(ctx, http.MethodGet, "", nil)
	if err != nil {
		return fmt.Errorf("keycloak: read realm security: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("keycloak: read realm security: status %d", resp.StatusCode)
	}
	var realm struct {
		AccessTokenLifespan *int `json:"accessTokenLifespan"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&realm); err != nil {
		return fmt.Errorf("keycloak: decode realm security: %w", err)
	}
	if realm.AccessTokenLifespan == nil || *realm.AccessTokenLifespan != expectedSeconds {
		return fmt.Errorf("keycloak: realm access token lifespan does not match expected %d seconds", expectedSeconds)
	}

	const pageSize = 100
	for first := 0; ; first += pageSize {
		resp, err := k.do(ctx, http.MethodGet, fmt.Sprintf("/clients?first=%d&max=%d", first, pageSize), nil)
		if err != nil {
			return fmt.Errorf("keycloak: list clients for token security: %w", err)
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			return fmt.Errorf("keycloak: list clients for token security: status %d", resp.StatusCode)
		}
		var clients []struct {
			ClientID   string            `json:"clientId"`
			Attributes map[string]string `json:"attributes"`
		}
		err = json.NewDecoder(resp.Body).Decode(&clients)
		_ = resp.Body.Close()
		if err != nil {
			return fmt.Errorf("keycloak: decode client token security: %w", err)
		}
		for _, client := range clients {
			raw, ok := client.Attributes["access.token.lifespan"]
			if !ok {
				continue
			}
			seconds, err := strconv.Atoi(raw)
			if err != nil || seconds <= 0 || seconds > expectedSeconds || seconds > MaxAccessTokenLifetimeSeconds {
				return fmt.Errorf("keycloak: client %s has invalid access token lifespan", client.ClientID)
			}
		}
		if len(clients) < pageSize {
			return nil
		}
	}
}
