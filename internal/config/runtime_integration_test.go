package config

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestRuntimeIntegrationDefaultsWithoutNATS(t *testing.T) {
	t.Setenv("INARI_NATS_URL", "")
	t.Setenv("INARI_NATS_STREAM_REPLICAS", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load without NATS: %v", err)
	}
	for _, field := range []string{"NATSURL", "NATSStreamReplicas"} {
		if reflect.ValueOf(*cfg).FieldByName(field).IsValid() {
			t.Errorf("removed field %s still exists", field)
		}
	}

	durations := map[string]time.Duration{
		"AgentSessionTTL":           30 * time.Second,
		"AgentSessionRenewInterval": 10 * time.Second,
		"AgentSessionRenewJitter":   2 * time.Second,
		"AgentListenerReconnectMax": 5 * time.Second,
		"AgentCommandRetryAfter":    30 * time.Second,
		"AgentCommandPollInterval":  30 * time.Second,
		"AgentCommandPollJitter":    7500 * time.Millisecond,
		"AgentCommandAckFallback":   5 * time.Second,
		"AgentPingInterval":         30 * time.Second,
		"OutboxClaimLease":          30 * time.Second,
		"OutboxRetryMin":            time.Second,
		"OutboxRetryMax":            30 * time.Second,
		"OutboxRetentionAge":        30 * 24 * time.Hour,
		"OutboxRetentionInterval":   15 * time.Minute,
		"AuthzInitialRetryInterval": 5 * time.Second,
	}
	value := reflect.ValueOf(*cfg)
	for field, want := range durations {
		got := value.FieldByName(field)
		if !got.IsValid() {
			t.Errorf("Config.%s is missing", field)
			continue
		}
		if got.Interface() != want {
			t.Errorf("Config.%s = %v, want %v", field, got.Interface(), want)
		}
	}
	ints := map[string]int{
		"OutboxWorkerBatch":         32,
		"OutboxReplayBatch":         100,
		"OutboxRetentionBatch":      500,
		"OutboxRetentionMaxBatches": 4,
	}
	for field, want := range ints {
		got := value.FieldByName(field)
		if !got.IsValid() || got.Interface() != want {
			t.Errorf("Config.%s = %v, want %d", field, got, want)
		}
	}
	for _, field := range []string{"OutboxListenerEnabled", "OutboxRetentionEnabled"} {
		got := value.FieldByName(field)
		if !got.IsValid() || got.Kind() != reflect.Bool || !got.Bool() {
			t.Errorf("Config.%s must default to true", field)
		}
	}
}

func TestProductionRuntimeValidation(t *testing.T) {
	t.Setenv("INARI_NATS_URL", "")
	t.Setenv("INARI_DEPLOYMENT_PROFILE", "production")
	t.Setenv("INARI_OUTBOX_RETENTION_AGE", "720h")

	t.Run("valid", func(t *testing.T) {
		t.Setenv("INARI_CACHE_BACKEND", "redis")
		t.Setenv("INARI_REDIS_URL", "rediss://redis.internal:6379/0")
		t.Setenv("INARI_OIDC_ISSUER_URL", "https://auth.example.org/realms/inari")
		t.Setenv("INARI_DATABASE_URL", "postgres://inari@postgres.internal/inari?sslmode=verify-full")
		t.Setenv("INARI_AGENT_INSTANCE_ID", "pod-uid")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("valid production config: %v", err)
		}
		if got := reflect.ValueOf(*cfg).FieldByName("DeploymentProfile"); !got.IsValid() || got.String() != "production" {
			t.Fatalf("DeploymentProfile = %v, want production", got)
		}
	})

	invalid := []struct {
		name, key, value, want string
	}{
		{"memory cache", "INARI_CACHE_BACKEND", "memory", "redis"},
		{"redis TLS", "INARI_REDIS_URL", "redis://redis.internal:6379/0", "rediss"},
		{"database TLS", "INARI_DATABASE_URL", "postgres://inari@postgres.internal/inari?sslmode=disable", "sslmode"},
		{"issuer TLS", "INARI_OIDC_ISSUER_URL", "http://auth.example.org/realms/inari", "https"},
		{"instance identity", "INARI_AGENT_INSTANCE_ID", "", "INARI_AGENT_INSTANCE_ID"},
		{"explicit retention", "INARI_OUTBOX_RETENTION_AGE", "", "INARI_OUTBOX_RETENTION_AGE"},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("INARI_CACHE_BACKEND", "redis")
			t.Setenv("INARI_REDIS_URL", "rediss://redis.internal:6379/0")
			t.Setenv("INARI_OIDC_ISSUER_URL", "https://auth.example.org/realms/inari")
			t.Setenv("INARI_DATABASE_URL", "postgres://inari@postgres.internal/inari?sslmode=verify-full")
			t.Setenv("INARI_AGENT_INSTANCE_ID", "pod-uid")
			t.Setenv(tc.key, tc.value)
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestRuntimeTimingValidation(t *testing.T) {
	t.Setenv("INARI_NATS_URL", "")
	for _, tc := range []struct {
		key, value, want string
	}{
		{"INARI_AGENT_SESSION_TTL", "12s", "SessionTTL"},
		{"INARI_AGENT_SESSION_RENEW_INTERVAL", "0s", "SessionRenewInterval"},
		{"INARI_AGENT_SESSION_RENEW_JITTER", "-1s", "SessionRenewJitter"},
		{"INARI_AGENT_COMMAND_POLL_INTERVAL", "1s", "CommandPollInterval"},
		{"INARI_OUTBOX_RETRY_MIN", "31s", "OutboxRetry"},
		{"INARI_OUTBOX_WORKER_BATCH", "0", "OutboxWorkerBatch"},
		{"INARI_OUTBOX_RETENTION_MAX_BATCHES", "0", "OutboxRetentionMaxBatches"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			t.Setenv(tc.key, tc.value)
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load error = %v, want substring %q", err, tc.want)
			}
		})
	}
}
