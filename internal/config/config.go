// Package config loads and validates MailSentinel service configuration from YAML
// files and MAILSENTINEL_* environment variables.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Config holds all configuration for the API server and background worker.
type Config struct {
	Environment string          `yaml:"environment"` // development, staging, production
	Server      ServerConfig    `yaml:"server"`
	Database    DatabaseConfig  `yaml:"database"`
	Redis       RedisConfig     `yaml:"redis"`
	DNS         DNSConfig       `yaml:"dns"`
	Auth        AuthConfig      `yaml:"auth"`
	RateLimit   RateLimitConfig `yaml:"rate_limit"`
	Providers   ProvidersConfig `yaml:"providers"`
	Retention   RetentionConfig `yaml:"retention"`
	Privacy     PrivacyConfig   `yaml:"privacy"`
}

type ServerConfig struct {
	Host            string        `yaml:"host"`
	Port            int           `yaml:"port"`
	ReadTimeout     time.Duration `yaml:"read_timeout"`
	WriteTimeout    time.Duration `yaml:"write_timeout"`
	IdleTimeout     time.Duration `yaml:"idle_timeout"`
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`
	MaxBodyBytes    int64         `yaml:"max_body_bytes"`
	AllowedOrigins  []string      `yaml:"allowed_origins"`
}

type DatabaseConfig struct {
	DSN             string        `yaml:"dsn"`
	MaxConns        int32         `yaml:"max_conns"`
	MinConns        int32         `yaml:"min_conns"`
	MaxConnLifetime time.Duration `yaml:"max_conn_lifetime"`
	RunMigrations   bool          `yaml:"run_migrations"`
}

type RedisConfig struct {
	Addr     string `yaml:"addr"`
	Password string `yaml:"password"`
	DB       int    `yaml:"db"`
	Enabled  bool   `yaml:"enabled"`
}

type DNSConfig struct {
	Resolver    string        `yaml:"resolver"`
	Timeout     time.Duration `yaml:"timeout"`
	CheckDNSSEC bool          `yaml:"check_dnssec"`
	EnableRDAP  bool          `yaml:"enable_rdap"`
}

type AuthConfig struct {
	JWTSecret       string        `yaml:"jwt_secret"`
	JWTIssuer       string        `yaml:"jwt_issuer"`
	AccessTokenTTL  time.Duration `yaml:"access_token_ttl"`
	RefreshTokenTTL time.Duration `yaml:"refresh_token_ttl"`
	HMACHashSecret  string        `yaml:"hmac_hash_secret"`
}

type RateLimitConfig struct {
	AuthPerMin      int `yaml:"auth_per_min"`
	ChecksPerMin    int `yaml:"checks_per_min"`
	DashboardPerMin int `yaml:"dashboard_per_min"`
}

type ProvidersConfig struct {
	AbuseIPDBKey    string `yaml:"abuseipdb_key"`
	VirusTotalKey   string `yaml:"virustotal_key"`
	SafeBrowsingKey string `yaml:"safebrowsing_key"`
	URLhausKey      string `yaml:"urlhaus_key"`
	SpamhausDQSKey  string `yaml:"spamhaus_dqs_key"`
}

type RetentionConfig struct {
	CheckResultsDays int `yaml:"check_results_days"`
	AuditLogsDays    int `yaml:"audit_logs_days"`
	DNSSnapshotsDays int `yaml:"dns_snapshots_days"`
}

type PrivacyConfig struct {
	StoreEmailHistoryByDefault bool `yaml:"store_email_history_by_default"`
	RedactLogs                 bool `yaml:"redact_logs"`
}

// Default returns a Config populated with safe defaults.
func Default() *Config {
	return &Config{
		Environment: "development",
		Server: ServerConfig{
			Host:            "0.0.0.0",
			Port:            8080,
			ReadTimeout:     15 * time.Second,
			WriteTimeout:    30 * time.Second,
			IdleTimeout:     60 * time.Second,
			ShutdownTimeout: 15 * time.Second,
			MaxBodyBytes:    1 << 20, // 1 MiB
		},
		Database: DatabaseConfig{
			MaxConns:        20,
			MinConns:        2,
			MaxConnLifetime: 30 * time.Minute,
			RunMigrations:   true,
		},
		Redis: RedisConfig{
			Addr:    "localhost:6379",
			Enabled: false,
		},
		DNS: DNSConfig{
			Timeout:     10 * time.Second,
			CheckDNSSEC: true,
			EnableRDAP:  true,
		},
		Auth: AuthConfig{
			JWTIssuer:       "mailsentinel",
			AccessTokenTTL:  15 * time.Minute,
			RefreshTokenTTL: 7 * 24 * time.Hour,
		},
		RateLimit: RateLimitConfig{
			AuthPerMin:      10,
			ChecksPerMin:    60,
			DashboardPerMin: 120,
		},
		Retention: RetentionConfig{
			CheckResultsDays: 90,
			AuditLogsDays:    365,
			DNSSnapshotsDays: 180,
		},
		Privacy: PrivacyConfig{
			StoreEmailHistoryByDefault: false,
			RedactLogs:                 true,
		},
	}
}

// Load reads optional YAML config from path, overlays MAILSENTINEL_* environment
// variables, and validates the final configuration.
func Load(path string) (*Config, error) {
	cfg := Default()

	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config %q: %w", path, err)
		}
		if err := yaml.Unmarshal(raw, cfg); err != nil {
			return nil, fmt.Errorf("parse config %q: %w", path, err)
		}
	}

	applyEnv(cfg)
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func applyEnv(cfg *Config) {
	if v := os.Getenv("MAILSENTINEL_ENV"); v != "" {
		cfg.Environment = strings.ToLower(v)
	}
	if v := os.Getenv("MAILSENTINEL_HOST"); v != "" {
		cfg.Server.Host = v
	}
	if v := os.Getenv("MAILSENTINEL_PORT"); v != "" {
		if p, err := strconv.Atoi(v); err == nil {
			cfg.Server.Port = p
		}
	}
	if v := os.Getenv("MAILSENTINEL_DATABASE_DSN"); v != "" {
		cfg.Database.DSN = v
	}
	if v := os.Getenv("MAILSENTINEL_REDIS_ADDR"); v != "" {
		cfg.Redis.Addr = v
		cfg.Redis.Enabled = true
	}
	if v := os.Getenv("MAILSENTINEL_REDIS_PASSWORD"); v != "" {
		cfg.Redis.Password = v
	}
	if v := os.Getenv("MAILSENTINEL_DNS_RESOLVER"); v != "" {
		cfg.DNS.Resolver = v
	}
	if v := os.Getenv("MAILSENTINEL_JWT_SECRET"); v != "" {
		cfg.Auth.JWTSecret = v
	}
	if v := os.Getenv("MAILSENTINEL_HMAC_SECRET"); v != "" {
		cfg.Auth.HMACHashSecret = v
	}
	if v := os.Getenv("MAILSENTINEL_ABUSEIPDB_KEY"); v != "" {
		cfg.Providers.AbuseIPDBKey = v
	}
	if v := os.Getenv("MAILSENTINEL_VIRUSTOTAL_KEY"); v != "" {
		cfg.Providers.VirusTotalKey = v
	}
	if v := os.Getenv("MAILSENTINEL_SAFEBROWSING_KEY"); v != "" {
		cfg.Providers.SafeBrowsingKey = v
	}
	if v := os.Getenv("MAILSENTINEL_URLHAUS_KEY"); v != "" {
		cfg.Providers.URLhausKey = v
	}
	if v := os.Getenv("MAILSENTINEL_SPAMHAUS_DQS_KEY"); v != "" {
		cfg.Providers.SpamhausDQSKey = v
	}
}

// Validate checks critical configuration invariants.
func (c *Config) Validate() error {
	if c.Server.Port < 1 || c.Server.Port > 65535 {
		return fmt.Errorf("config: invalid server port %d", c.Server.Port)
	}
	if c.Server.MaxBodyBytes <= 0 {
		return fmt.Errorf("config: max_body_bytes must be positive")
	}
	if c.DNS.Timeout <= 0 {
		return fmt.Errorf("config: dns timeout must be positive")
	}
	if strings.EqualFold(c.Environment, "production") {
		if len(c.Auth.JWTSecret) < 32 {
			return fmt.Errorf("config: jwt_secret must be at least 32 characters in production")
		}
		if len(c.Auth.HMACHashSecret) < 32 {
			return fmt.Errorf("config: hmac_hash_secret must be at least 32 characters in production")
		}
	}
	return nil
}
