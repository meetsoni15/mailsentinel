package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoad_DefaultsAndEnvOverrides(t *testing.T) {
	tmp := t.TempDir()
	cfgFile := filepath.Join(tmp, "config.yaml")
	if err := os.WriteFile(cfgFile, []byte("server:\n  port: 9090\ndns:\n  resolver: 9.9.9.9:53\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Setenv("MAILSENTINEL_PORT", "8888")
	t.Setenv("MAILSENTINEL_ENV", "staging")

	cfg, err := Load(cfgFile)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.Server.Port != 8888 {
		t.Errorf("expected env override port 8888, got %d", cfg.Server.Port)
	}
	if cfg.DNS.Resolver != "9.9.9.9:53" {
		t.Errorf("expected yaml resolver 9.9.9.9:53, got %q", cfg.DNS.Resolver)
	}
	if cfg.Privacy.StoreEmailHistoryByDefault {
		t.Errorf("expected StoreEmailHistoryByDefault to be false by default")
	}
}

func TestValidate_ProductionRequiresSecrets(t *testing.T) {
	cfg := Default()
	cfg.Environment = "production"
	if err := cfg.Validate(); err == nil {
		t.Fatalf("expected validation error in production without JWT/HMAC secrets")
	}

	cfg.Auth.JWTSecret = "0123456789abcdef0123456789abcdef"
	cfg.Auth.HMACHashSecret = "fedcba9876543210fedcba9876543210"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected validation error with strong secrets: %v", err)
	}
}
