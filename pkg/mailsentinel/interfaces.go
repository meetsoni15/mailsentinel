package mailsentinel

import (
	"context"
	"net"
	"time"
)

// --------------------------------------------------------------------------
// DNS Resolver Interface
// --------------------------------------------------------------------------

// DNSResolver abstracts DNS lookups so callers can supply custom resolvers,
// mock resolvers for testing, or caching resolvers.
type DNSResolver interface {
	// LookupA returns the IPv4 addresses for the given domain.
	LookupA(ctx context.Context, domain string) ([]string, error)

	// LookupAAAA returns the IPv6 addresses for the given domain.
	LookupAAAA(ctx context.Context, domain string) ([]string, error)

	// LookupMX returns the MX records for the given domain, sorted by preference.
	LookupMX(ctx context.Context, domain string) ([]*net.MX, error)

	// LookupNS returns the authoritative nameservers for the given domain.
	LookupNS(ctx context.Context, domain string) ([]*net.NS, error)

	// LookupTXT returns the TXT records for the given domain.
	LookupTXT(ctx context.Context, domain string) ([]string, error)

	// LookupCAA returns the CAA records for the given domain.
	LookupCAA(ctx context.Context, domain string) ([]CAARecord, error)

	// LookupSOA returns the SOA record for the given domain.
	LookupSOA(ctx context.Context, domain string) (*SOARecord, error)

	// LookupPTR performs a reverse DNS lookup for the given IP address.
	LookupPTR(ctx context.Context, ip string) ([]string, error)

	// LookupCNAME returns the canonical name for the given domain.
	LookupCNAME(ctx context.Context, domain string) (string, error)

	// HasDNSSEC checks whether the given domain has valid DNSSEC signatures.
	HasDNSSEC(ctx context.Context, domain string) (bool, error)
}

// --------------------------------------------------------------------------
// Storage Interface
// --------------------------------------------------------------------------

// StorageBackend persists check results and domain data. Implementations
// are optional — the library works without one.
type StorageBackend interface {
	// StoreEmailCheck persists an email check result.
	StoreEmailCheck(ctx context.Context, result *EmailCheckResult) error

	// StoreDomainCheck persists a domain check result.
	StoreDomainCheck(ctx context.Context, result *DomainCheckResult) error

	// StoreIPCheck persists an IP check result.
	StoreIPCheck(ctx context.Context, result *IPCheckResult) error

	// GetDomainHistory returns historical check results for a domain.
	GetDomainHistory(ctx context.Context, domain string, limit int) ([]DomainCheckResult, error)
}

// --------------------------------------------------------------------------
// Cache Interface
// --------------------------------------------------------------------------

// CacheBackend provides a key-value cache for lookup results.
// Implementations are optional — the library falls back to an in-memory
// cache if none is provided.
type CacheBackend interface {
	// Get returns the cached value for the given key, or an error if not found.
	Get(ctx context.Context, key string) ([]byte, error)

	// Set stores a value in the cache with the given TTL.
	Set(ctx context.Context, key string, value []byte, ttl time.Duration) error

	// Delete removes a value from the cache.
	Delete(ctx context.Context, key string) error
}

// --------------------------------------------------------------------------
// Reputation Provider Interface
// --------------------------------------------------------------------------

// RateLimit describes the rate-limiting parameters for a provider.
type RateLimit struct {
	RequestsPerSecond float64 `json:"requests_per_second"`
	BurstSize         int     `json:"burst_size"`
}

// ReputationProvider is the interface for threat intelligence providers.
// Each provider can check domains and/or IPs and return findings.
type ReputationProvider interface {
	// Name returns the human-readable provider name.
	Name() string

	// CheckDomain checks a domain against this provider's intelligence.
	CheckDomain(ctx context.Context, domain string) ([]Finding, error)

	// CheckIP checks an IP address against this provider's intelligence.
	CheckIP(ctx context.Context, ip string) ([]Finding, error)

	// Available reports whether the provider is currently operational.
	Available() bool

	// RateLimit returns the provider's rate-limiting configuration.
	RateLimit() RateLimit
}

// RDAPClient retrieves domain and IP registration metadata via RDAP.
type RDAPClient interface {
	// LookupDomain queries RDAP registration metadata for a domain.
	LookupDomain(ctx context.Context, domain string) (*RDAPInfo, error)

	// LookupIP queries RDAP network/ASN metadata for an IP address.
	LookupIP(ctx context.Context, ip string) (*IPNetworkInfo, error)
}

// DisposableChecker checks whether a domain belongs to a disposable email service.
type DisposableChecker interface {
	IsDisposable(ctx context.Context, domain string) bool
}
