package scaletest

import (
	"strings"
	"testing"
)

func TestDisposableRunConfigFailsClosed(t *testing.T) {
	valid := RunConfig{RunID: "run-1", Profile: "million-v1", OutputDir: "/tmp/evidence",
		DatabaseURL: "postgres://inari:scale@127.0.0.1:5432/inari_adoption_scale_run1?sslmode=disable", Confirmation: "yes"}
	if err := ValidateRunConfig(valid); err != nil {
		t.Fatalf("valid disposable config rejected: %v", err)
	}
	for name, mutate := range map[string]func(*RunConfig){
		"missing confirmation": func(c *RunConfig) { c.Confirmation = "" },
		"ordinary database":    func(c *RunConfig) { c.DatabaseURL = "postgres://inari:scale@localhost/inari?sslmode=disable" },
		"invalid run id":       func(c *RunConfig) { c.RunID = "../other" },
		"missing output":       func(c *RunConfig) { c.OutputDir = "" },
		"unknown profile":      func(c *RunConfig) { c.Profile = "production" },
	} {
		t.Run(name, func(t *testing.T) {
			config := valid
			mutate(&config)
			if err := ValidateRunConfig(config); err == nil {
				t.Fatal("unsafe config accepted")
			}
		})
	}
}

func TestDatabaseNameRejectsMalformedURL(t *testing.T) {
	name, err := DatabaseName("postgres://u:p@host/inari_adoption_scale_test?sslmode=disable")
	if err != nil || name != "inari_adoption_scale_test" {
		t.Fatalf("database name = %q, err=%v", name, err)
	}
	if _, err := DatabaseName("://bad"); err == nil || !strings.Contains(err.Error(), "missing protocol scheme") {
		t.Fatalf("malformed URL error = %v", err)
	}
}
