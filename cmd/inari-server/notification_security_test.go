package main

import (
	"encoding/base64"
	"log/slog"
	"testing"

	"github.com/7K-Inari/inari-server/internal/config"
)

func TestNotificationCipherProfile(t *testing.T) {
	t.Setenv("INARI_CREDENTIAL_KEK_FILE", "")
	t.Setenv("INARI_CREDENTIAL_KEK", "")
	if cipher, err := notificationCipherForProfile(&config.Config{DeploymentProfile: "development"}, slog.Default()); err != nil || cipher != nil {
		t.Fatalf("development cipher=%v err=%v, want optional secretless mode", cipher, err)
	}
	if _, err := notificationCipherForProfile(&config.Config{DeploymentProfile: "production"}, slog.Default()); err == nil {
		t.Fatal("production accepted a missing notification KEK")
	}
	t.Setenv("INARI_CREDENTIAL_KEK", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if cipher, err := notificationCipherForProfile(&config.Config{DeploymentProfile: "production"}, slog.Default()); err != nil || cipher == nil {
		t.Fatalf("valid production KEK cipher=%v err=%v", cipher, err)
	}
}
