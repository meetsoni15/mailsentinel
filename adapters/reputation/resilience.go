// Package reputation provides resilient threat intelligence provider wrappers
// and concrete adapters (AbuseIPDB, VirusTotal, Google Safe Browsing, URLhaus,
// OpenPhish, and Spamhaus DQS).
package reputation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"syscall"
	"time"

	ms "github.com/meetsoni15/mailsentinel/pkg/mailsentinel"
)

// ProviderHealth exposes runtime health and freshness metrics for a provider.
type ProviderHealth struct {
	Name                string    `json:"name"`
	State               string    `json:"state"` // closed, open, half_open
	ConsecutiveFailures int       `json:"consecutive_failures"`
	LastSuccess         time.Time `json:"last_success,omitempty"`
	LastFailure         time.Time `json:"last_failure,omitempty"`
	LastError           string    `json:"last_error,omitempty"`
}

// ResilientConfig configures rate limiting, caching, retries, and circuit breaking.
type ResilientConfig struct {
	Cache            ms.CacheBackend
	CacheTTL         time.Duration
	MaxRetries       int
	InitialBackoff   time.Duration
	FailureThreshold int
	Cooldown         time.Duration
}

// ResilientProvider wraps a ReputationProvider with rate limiting, caching,
// exponential backoff retries, and a circuit breaker.
type ResilientProvider struct {
	inner ms.ReputationProvider
	cfg   ResilientConfig

	mu          sync.Mutex
	tokens      float64
	lastRefill  time.Time
	cbState     string // "closed", "open", "half_open"
	failures    int
	openedAt    time.Time
	lastSuccess time.Time
	lastFailure time.Time
	lastErr     string
	memCache    map[string]cachedFindings
}

type cachedFindings struct {
	findings  []ms.Finding
	expiresAt time.Time
}

// WrapResilient wraps a ReputationProvider with resilience policies.
func WrapResilient(inner ms.ReputationProvider, cfg ResilientConfig) *ResilientProvider {
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = 15 * time.Minute
	}
	if cfg.MaxRetries < 0 {
		cfg.MaxRetries = 0
	}
	if cfg.InitialBackoff <= 0 {
		cfg.InitialBackoff = 200 * time.Millisecond
	}
	if cfg.FailureThreshold <= 0 {
		cfg.FailureThreshold = 3
	}
	if cfg.Cooldown <= 0 {
		cfg.Cooldown = 60 * time.Second
	}
	rl := inner.RateLimit()
	burst := float64(rl.BurstSize)
	if burst < 1 {
		burst = 1
	}
	return &ResilientProvider{
		inner:      inner,
		cfg:        cfg,
		tokens:     burst,
		lastRefill: time.Now(),
		cbState:    "closed",
		memCache:   make(map[string]cachedFindings),
	}
}

func (r *ResilientProvider) Name() string            { return r.inner.Name() }
func (r *ResilientProvider) RateLimit() ms.RateLimit { return r.inner.RateLimit() }
func (r *ResilientProvider) Available() bool {
	if !r.inner.Available() {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cbState == "open" {
		if time.Since(r.openedAt) >= r.cfg.Cooldown {
			r.cbState = "half_open"
			return true
		}
		return false
	}
	return true
}

// Health returns a snapshot of the provider's circuit breaker state.
func (r *ResilientProvider) Health() ProviderHealth {
	r.mu.Lock()
	defer r.mu.Unlock()
	return ProviderHealth{
		Name:                r.inner.Name(),
		State:               r.cbState,
		ConsecutiveFailures: r.failures,
		LastSuccess:         r.lastSuccess,
		LastFailure:         r.lastFailure,
		LastError:           r.lastErr,
	}
}

func (r *ResilientProvider) CheckDomain(ctx context.Context, domain string) ([]ms.Finding, error) {
	return r.execute(ctx, "domain:"+strings.ToLower(domain), func() ([]ms.Finding, error) {
		return r.inner.CheckDomain(ctx, domain)
	})
}

func (r *ResilientProvider) CheckIP(ctx context.Context, ip string) ([]ms.Finding, error) {
	return r.execute(ctx, "ip:"+strings.TrimSpace(ip), func() ([]ms.Finding, error) {
		return r.inner.CheckIP(ctx, ip)
	})
}

func (r *ResilientProvider) execute(ctx context.Context, cacheKey string, fn func() ([]ms.Finding, error)) ([]ms.Finding, error) {
	if findings, ok := r.getCached(ctx, cacheKey); ok {
		return findings, nil
	}

	if !r.Available() {
		return nil, fmt.Errorf("%w: %s circuit open or unconfigured", ms.ErrProviderUnavailable, r.inner.Name())
	}

	var lastErr error
	for attempt := 0; attempt <= r.cfg.MaxRetries; attempt++ {
		if err := r.takeToken(ctx); err != nil {
			return nil, err
		}

		findings, err := fn()
		if err == nil {
			r.recordSuccess()
			r.setCached(ctx, cacheKey, findings)
			return findings, nil
		}

		lastErr = err
		if errors.Is(err, ms.ErrProviderUnavailable) || errors.Is(err, ms.ErrInvalidIP) || errors.Is(err, ms.ErrInvalidDomain) {
			break
		}

		if attempt < r.cfg.MaxRetries {
			backoff := time.Duration(float64(r.cfg.InitialBackoff) * math.Pow(2, float64(attempt)))
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
	}

	r.recordFailure(lastErr)
	return nil, lastErr
}

func (r *ResilientProvider) takeToken(ctx context.Context) error {
	rl := r.inner.RateLimit()
	if rl.RequestsPerSecond <= 0 {
		return nil
	}

	for {
		r.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(r.lastRefill).Seconds()
		burst := float64(rl.BurstSize)
		if burst < 1 {
			burst = 1
		}
		r.tokens = math.Min(burst, r.tokens+elapsed*rl.RequestsPerSecond)
		r.lastRefill = now

		if r.tokens >= 1.0 {
			r.tokens -= 1.0
			r.mu.Unlock()
			return nil
		}
		waitDur := time.Duration(((1.0 - r.tokens) / rl.RequestsPerSecond) * float64(time.Second))
		r.mu.Unlock()

		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (r *ResilientProvider) recordSuccess() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failures = 0
	r.cbState = "closed"
	r.lastSuccess = time.Now().UTC()
	r.lastErr = ""
}

func (r *ResilientProvider) recordFailure(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failures++
	r.lastFailure = time.Now().UTC()
	if err != nil {
		r.lastErr = err.Error()
	}
	if r.failures >= r.cfg.FailureThreshold {
		r.cbState = "open"
		r.openedAt = time.Now()
	}
}

func (r *ResilientProvider) getCached(ctx context.Context, key string) ([]ms.Finding, bool) {
	fullKey := "rep:" + r.inner.Name() + ":" + key
	if r.cfg.Cache != nil {
		if raw, err := r.cfg.Cache.Get(ctx, fullKey); err == nil && len(raw) > 0 {
			var findings []ms.Finding
			if json.Unmarshal(raw, &findings) == nil {
				return findings, true
			}
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.memCache[fullKey]
	if !ok || time.Now().After(entry.expiresAt) {
		return nil, false
	}
	out := make([]ms.Finding, len(entry.findings))
	copy(out, entry.findings)
	return out, true
}

func (r *ResilientProvider) setCached(ctx context.Context, key string, findings []ms.Finding) {
	fullKey := "rep:" + r.inner.Name() + ":" + key
	if r.cfg.Cache != nil {
		if raw, err := json.Marshal(findings); err == nil {
			_ = r.cfg.Cache.Set(ctx, fullKey, raw, r.cfg.CacheTTL)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := make([]ms.Finding, len(findings))
	copy(cp, findings)
	r.memCache[fullKey] = cachedFindings{
		findings:  cp,
		expiresAt: time.Now().Add(r.cfg.CacheTTL),
	}
}

// --------------------------------------------------------------------------
// SSRF-safe HTTP client shared by external adapters
// --------------------------------------------------------------------------

var blockedNets []*net.IPNet

func init() {
	for _, c := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
		"::1/128", "fc00::/7", "fe80::/10",
	} {
		if _, n, err := net.ParseCIDR(c); err == nil {
			blockedNets = append(blockedNets, n)
		}
	}
}

func newSafeHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer := &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
				return fmt.Errorf("ssrf guard: blocked non-public IP %s", host)
			}
			for _, n := range blockedNets {
				if n.Contains(ip) {
					return fmt.Errorf("ssrf guard: blocked reserved IP %s", host)
				}
			}
			return nil
		},
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:         dialer.DialContext,
			TLSHandshakeTimeout: timeout,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("blocked non-https redirect")
			}
			return nil
		},
	}
}
