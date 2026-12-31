package config

import (
	"testing"
	"time"
)

func TestAdoptionConfigurationBounds(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{name: "refresh above five minutes", mutate: func(c *Config) { c.AdoptionRefreshInterval = 6 * time.Minute }},
		{name: "zero refresh", mutate: func(c *Config) { c.AdoptionRefreshInterval = 0 }},
		{name: "zero batch", mutate: func(c *Config) { c.AdoptionBatch = 0 }},
		{name: "batch above 500", mutate: func(c *Config) { c.AdoptionBatch = 501 }},
		{name: "detail below 35 days", mutate: func(c *Config) { c.AdoptionDetailRetention = 34 * 24 * time.Hour }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg, err := Load()
			if err != nil {
				t.Fatal(err)
			}
			test.mutate(cfg)
			if err := validateRuntimeIntegration(cfg); err == nil {
				t.Fatal("invalid adoption configuration was accepted")
			}
		})
	}
}
