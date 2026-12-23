package main

import (
	"fmt"
	"log/slog"

	"github.com/7K-Inari/inari-server/internal/config"
	"github.com/7K-Inari/inari-server/internal/cryptoenvelope"
)

// notificationCipherForProfile enables encrypted HMAC storage when configured.
// Development may remain secretless; production must provide a valid KEK.
func notificationCipherForProfile(cfg *config.Config, log *slog.Logger) (*cryptoenvelope.Cipher, error) {
	kek, err := cryptoenvelope.LoadKEK()
	if err != nil {
		if cfg.DeploymentProfile == "production" {
			return nil, fmt.Errorf("production notification encryption: %w", err)
		}
		log.Warn("notification HMAC encryption disabled; only secretless endpoints are usable")
		return nil, nil
	}
	return cryptoenvelope.New(kek)
}
