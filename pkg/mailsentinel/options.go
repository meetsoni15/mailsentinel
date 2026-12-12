package mailsentinel

import "time"

// Option configures a Scanner. Options are applied in order, and later
// options override earlier ones.
type Option func(*scannerConfig) error

// scannerConfig holds all configurable settings for a Scanner instance.
type scannerConfig struct {
	timeout          time.Duration
	dnsServer        string
	customResolver   DNSResolver
	reputationChecks bool
	concurrency      int
	cache            CacheBackend
	storage          StorageBackend
	providers        []ReputationProvider
	dnssecCheck      bool
}

// defaultConfig returns sensible defaults.
func defaultConfig() *scannerConfig {
	return &scannerConfig{
		timeout:          30 * time.Second,
		dnsServer:        "", // use system resolver
		reputationChecks: false,
		concurrency:      10,
		dnssecCheck:      true,
	}
}

// WithTimeout sets the maximum time allowed for a single check operation.
// The default is 30 seconds.
func WithTimeout(d time.Duration) Option {
	return func(c *scannerConfig) error {
		if d <= 0 {
			return &CheckError{Op: "WithTimeout", Message: "timeout must be positive"}
		}
		c.timeout = d
		return nil
	}
}

// WithDNSResolver sets a custom DNS server address (e.g. "1.1.1.1:53").
// When set, the scanner bypasses the system resolver and queries this
// server directly.
func WithDNSResolver(addr string) Option {
	return func(c *scannerConfig) error {
		if addr == "" {
			return &CheckError{Op: "WithDNSResolver", Message: "address must not be empty"}
		}
		c.dnsServer = addr
		return nil
	}
}

// WithCustomResolver sets a fully custom DNSResolver implementation.
// This takes precedence over WithDNSResolver.
func WithCustomResolver(r DNSResolver) Option {
	return func(c *scannerConfig) error {
		if r == nil {
			return &CheckError{Op: "WithCustomResolver", Message: "resolver must not be nil"}
		}
		c.customResolver = r
		return nil
	}
}

// WithReputationChecks enables or disables external reputation provider
// queries. Disabled by default; enable only if providers are configured.
func WithReputationChecks(enabled bool) Option {
	return func(c *scannerConfig) error {
		c.reputationChecks = enabled
		return nil
	}
}

// WithConcurrency sets the maximum number of concurrent DNS lookups or
// provider queries within a single check. The default is 10.
func WithConcurrency(n int) Option {
	return func(c *scannerConfig) error {
		if n < 1 {
			return &CheckError{Op: "WithConcurrency", Message: "concurrency must be >= 1"}
		}
		c.concurrency = n
		return nil
	}
}

// WithCache sets an optional cache backend for lookup results.
func WithCache(c CacheBackend) Option {
	return func(cfg *scannerConfig) error {
		cfg.cache = c
		return nil
	}
}

// WithStorage sets an optional storage backend for persisting check results.
func WithStorage(s StorageBackend) Option {
	return func(cfg *scannerConfig) error {
		cfg.storage = s
		return nil
	}
}

// WithProviders registers threat intelligence providers.
func WithProviders(providers ...ReputationProvider) Option {
	return func(cfg *scannerConfig) error {
		cfg.providers = append(cfg.providers, providers...)
		return nil
	}
}

// WithDNSSEC enables or disables DNSSEC validation checks. Enabled by default.
func WithDNSSEC(enabled bool) Option {
	return func(c *scannerConfig) error {
		c.dnssecCheck = enabled
		return nil
	}
}
