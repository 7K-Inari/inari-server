package agentfleet

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var artifactJWT = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)

var forbiddenArtifactKeys = map[string]bool{
	"clientsecret": true, "client_secret": true, "registrationtoken": true,
	"bootstraptoken": true, "authorization": true, "cookie": true,
	"vault": true, "secret": true, "payload": true,
}

var highCardinalityLabels = map[string]bool{
	"org": true, "org_id": true, "tenant": true, "tenant_id": true,
	"cluster": true, "cluster_id": true, "user": true, "user_id": true,
	"command": true, "command_id": true,
}

// SanitizeArtifact validates a small aggregate before publication. Per-agent
// cluster IDs are allowed in JSON, but never inside Prometheus labels.
func SanitizeArtifact(value any, secrets []string) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var normalized any
	if err := json.Unmarshal(raw, &normalized); err != nil {
		return nil, err
	}
	if err := inspectArtifact(normalized, secrets, false); err != nil {
		return nil, err
	}
	text := string(raw)
	for _, secret := range secrets {
		if secret != "" && strings.Contains(text, secret) {
			return nil, errors.New("agentfleet: configured secret detected in artifact")
		}
	}
	if artifactJWT.MatchString(text) {
		return nil, errors.New("agentfleet: JWT detected in artifact")
	}
	return raw, nil
}

func inspectArtifact(value any, secrets []string, inLabels bool) error {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			lower := strings.ToLower(key)
			if forbiddenArtifactKeys[lower] {
				return fmt.Errorf("agentfleet: forbidden field %q in artifact", key)
			}
			if inLabels && highCardinalityLabels[lower] {
				return fmt.Errorf("agentfleet: high-cardinality label %q", key)
			}
			if err := inspectArtifact(child, secrets, inLabels || lower == "labels"); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range typed {
			if err := inspectArtifact(child, secrets, inLabels); err != nil {
				return err
			}
		}
	case string:
		for _, secret := range secrets {
			if secret != "" && strings.Contains(typed, secret) {
				return errors.New("agentfleet: configured secret detected in artifact")
			}
		}
		if artifactJWT.MatchString(typed) {
			return errors.New("agentfleet: JWT detected in artifact")
		}
	}
	return nil
}
