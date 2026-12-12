package mailsentinel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
)

// DefaultResolver implements DNSResolver using miekg/dns with retries,
// timeout handling, and an optional bounded in-memory TTL cache.
type DefaultResolver struct {
	server  string
	client  *mdns.Client
	cache   *dnsCache
	timeout time.Duration
	retries int
}

// ResolverOption configures DefaultResolver.
type ResolverOption func(*DefaultResolver)

// WithServerAddr sets the upstream DNS server (e.g., "1.1.1.1:53").
func WithServerAddr(addr string) ResolverOption {
	return func(r *DefaultResolver) {
		if addr != "" && !strings.Contains(addr, ":") {
			addr += ":53"
		}
		r.server = addr
	}
}

// WithQueryTimeout sets the per-query timeout duration.
func WithQueryTimeout(d time.Duration) ResolverOption {
	return func(r *DefaultResolver) {
		if d > 0 {
			r.timeout = d
		}
	}
}

// WithQueryRetries sets retry attempts on transient network timeouts.
func WithQueryRetries(n int) ResolverOption {
	return func(r *DefaultResolver) {
		if n >= 0 {
			r.retries = n
		}
	}
}

// WithResolverCache enables or disables the built-in in-memory TTL cache.
func WithResolverCache(enabled bool) ResolverOption {
	return func(r *DefaultResolver) {
		if !enabled {
			if r.cache != nil {
				r.cache.close()
				r.cache = nil
			}
		} else if r.cache == nil {
			r.cache = newDNSCache()
		}
	}
}

// NewDefaultResolver creates a new DNS resolver.
func NewDefaultResolver(opts ...ResolverOption) *DefaultResolver {
	r := &DefaultResolver{
		timeout: 5 * time.Second,
		retries: 2,
		cache:   newDNSCache(),
	}
	for _, opt := range opts {
		opt(r)
	}
	r.client = &mdns.Client{
		Timeout: r.timeout,
		Net:     "udp",
	}
	return r
}

// Close stops background cache cleanup goroutines.
func (r *DefaultResolver) Close() error {
	if r.cache != nil {
		r.cache.close()
	}
	return nil
}

func (r *DefaultResolver) query(ctx context.Context, name string, qtype uint16) (*mdns.Msg, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrContextCanceled, err)
	}

	fqdn := mdns.Fqdn(name)
	cacheKey := fmt.Sprintf("%s:%d", fqdn, qtype)

	if r.cache != nil {
		if msg, ok := r.cache.get(cacheKey); ok {
			return msg, nil
		}
	}

	msg := new(mdns.Msg)
	msg.SetQuestion(fqdn, qtype)
	msg.RecursionDesired = true

	server := r.server
	if server == "" {
		server = systemResolver()
	}

	var resp *mdns.Msg
	var err error

	for attempt := 0; attempt <= r.retries; attempt++ {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%w: %v", ErrContextCanceled, ctx.Err())
		}

		resp, _, err = r.client.ExchangeContext(ctx, msg, server)
		if err == nil {
			break
		}

		if !isTimeout(err) {
			return nil, fmt.Errorf("%w: %s %s: %v", ErrDNSLookupFailed, fqdn, mdns.TypeToString[qtype], err)
		}

		if attempt < r.retries {
			timer := time.NewTimer(time.Duration(attempt+1) * 150 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, fmt.Errorf("%w: %v", ErrContextCanceled, ctx.Err())
			case <-timer.C:
			}
		}
	}

	if err != nil {
		if isTimeout(err) {
			return nil, fmt.Errorf("%w: %s %s: %v", ErrDNSTimeout, fqdn, mdns.TypeToString[qtype], err)
		}
		return nil, fmt.Errorf("%w: %s %s: %v", ErrDNSLookupFailed, fqdn, mdns.TypeToString[qtype], err)
	}

	if resp == nil {
		return nil, fmt.Errorf("%w: %s %s: empty response", ErrDNSLookupFailed, fqdn, mdns.TypeToString[qtype])
	}

	if resp.Rcode == mdns.RcodeNameError {
		return nil, fmt.Errorf("%w: nxdomain for %s", ErrNoRecord, fqdn)
	}

	if resp.Rcode != mdns.RcodeSuccess {
		return nil, fmt.Errorf("%w: %s %s: rcode %s", ErrDNSLookupFailed, fqdn, mdns.TypeToString[qtype], mdns.RcodeToString[resp.Rcode])
	}

	if r.cache != nil {
		ttl := minTTL(resp)
		if ttl > 0 {
			r.cache.set(cacheKey, resp, time.Duration(ttl)*time.Second)
		}
	}

	return resp, nil
}

// LookupA retrieves IPv4 addresses.
func (r *DefaultResolver) LookupA(ctx context.Context, domain string) ([]string, error) {
	resp, err := r.query(ctx, domain, mdns.TypeA)
	if err != nil {
		return nil, err
	}
	var results []string
	for _, ans := range resp.Answer {
		if a, ok := ans.(*mdns.A); ok {
			results = append(results, a.A.String())
		}
	}
	return results, nil
}

// LookupAAAA retrieves IPv6 addresses.
func (r *DefaultResolver) LookupAAAA(ctx context.Context, domain string) ([]string, error) {
	resp, err := r.query(ctx, domain, mdns.TypeAAAA)
	if err != nil {
		return nil, err
	}
	var results []string
	for _, ans := range resp.Answer {
		if aaaa, ok := ans.(*mdns.AAAA); ok {
			results = append(results, aaaa.AAAA.String())
		}
	}
	return results, nil
}

// LookupMX retrieves MX records sorted by preference.
func (r *DefaultResolver) LookupMX(ctx context.Context, domain string) ([]*net.MX, error) {
	resp, err := r.query(ctx, domain, mdns.TypeMX)
	if err != nil {
		return nil, err
	}
	var results []*net.MX
	for _, ans := range resp.Answer {
		if mx, ok := ans.(*mdns.MX); ok {
			results = append(results, &net.MX{
				Host: strings.TrimSuffix(mx.Mx, "."),
				Pref: mx.Preference,
			})
		}
	}
	sort.Slice(results, func(i, j int) bool {
		if results[i].Pref == results[j].Pref {
			return results[i].Host < results[j].Host
		}
		return results[i].Pref < results[j].Pref
	})
	return results, nil
}

// LookupNS retrieves authoritative NS records.
func (r *DefaultResolver) LookupNS(ctx context.Context, domain string) ([]*net.NS, error) {
	resp, err := r.query(ctx, domain, mdns.TypeNS)
	if err != nil {
		return nil, err
	}
	var results []*net.NS
	for _, ans := range resp.Answer {
		if ns, ok := ans.(*mdns.NS); ok {
			results = append(results, &net.NS{
				Host: strings.TrimSuffix(ns.Ns, "."),
			})
		}
	}
	return results, nil
}

// LookupTXT retrieves TXT records.
func (r *DefaultResolver) LookupTXT(ctx context.Context, domain string) ([]string, error) {
	resp, err := r.query(ctx, domain, mdns.TypeTXT)
	if err != nil {
		return nil, err
	}
	var results []string
	for _, ans := range resp.Answer {
		if txt, ok := ans.(*mdns.TXT); ok {
			results = append(results, strings.Join(txt.Txt, ""))
		}
	}
	return results, nil
}

// LookupCAA retrieves CAA records.
func (r *DefaultResolver) LookupCAA(ctx context.Context, domain string) ([]CAARecord, error) {
	resp, err := r.query(ctx, domain, mdns.TypeCAA)
	if err != nil {
		return nil, err
	}
	var results []CAARecord
	for _, ans := range resp.Answer {
		if caa, ok := ans.(*mdns.CAA); ok {
			results = append(results, CAARecord{
				Flag:  caa.Flag,
				Tag:   caa.Tag,
				Value: caa.Value,
			})
		}
	}
	return results, nil
}

// LookupSOA retrieves the SOA record.
func (r *DefaultResolver) LookupSOA(ctx context.Context, domain string) (*SOARecord, error) {
	resp, err := r.query(ctx, domain, mdns.TypeSOA)
	if err != nil {
		return nil, err
	}
	for _, ans := range resp.Answer {
		if soa, ok := ans.(*mdns.SOA); ok {
			return soaFromRR(soa), nil
		}
	}
	for _, ns := range resp.Ns {
		if soa, ok := ns.(*mdns.SOA); ok {
			return soaFromRR(soa), nil
		}
	}
	return nil, fmt.Errorf("%w: no SOA record for %s", ErrNoRecord, domain)
}

func soaFromRR(soa *mdns.SOA) *SOARecord {
	return &SOARecord{
		PrimaryNS:  strings.TrimSuffix(soa.Ns, "."),
		AdminEmail: strings.TrimSuffix(soa.Mbox, "."),
		Serial:     soa.Serial,
		Refresh:    soa.Refresh,
		Retry:      soa.Retry,
		Expire:     soa.Expire,
		MinTTL:     soa.Minttl,
	}
}

// LookupPTR retrieves PTR records for an IP address.
func (r *DefaultResolver) LookupPTR(ctx context.Context, ip string) ([]string, error) {
	arpa, err := mdns.ReverseAddr(ip)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid IP for PTR: %v", ErrInvalidIP, err)
	}
	resp, err := r.query(ctx, arpa, mdns.TypePTR)
	if err != nil {
		return nil, err
	}
	var results []string
	for _, ans := range resp.Answer {
		if ptr, ok := ans.(*mdns.PTR); ok {
			results = append(results, strings.TrimSuffix(ptr.Ptr, "."))
		}
	}
	return results, nil
}

// LookupCNAME retrieves the canonical name for a domain.
func (r *DefaultResolver) LookupCNAME(ctx context.Context, domain string) (string, error) {
	resp, err := r.query(ctx, domain, mdns.TypeCNAME)
	if err != nil {
		return "", err
	}
	for _, ans := range resp.Answer {
		if cname, ok := ans.(*mdns.CNAME); ok {
			return strings.TrimSuffix(cname.Target, "."), nil
		}
	}
	return "", nil
}

// HasDNSSEC validates whether DNSSEC signatures are authenticated by the resolver.
func (r *DefaultResolver) HasDNSSEC(ctx context.Context, domain string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("%w: %v", ErrContextCanceled, err)
	}

	name := mdns.Fqdn(domain)
	msg := new(mdns.Msg)
	msg.SetQuestion(name, mdns.TypeA)
	msg.RecursionDesired = true
	msg.SetEdns0(4096, true)

	server := r.server
	if server == "" {
		server = systemResolver()
	}

	resp, _, err := r.client.ExchangeContext(ctx, msg, server)
	if err != nil {
		return false, err
	}
	return resp.AuthenticatedData, nil
}

// lookupAllRecords collects all standard DNS records concurrently for any DNSResolver.
func lookupAllRecords(ctx context.Context, resolver DNSResolver, domain string) (*DNSRecords, error) {
	var (
		wg    sync.WaitGroup
		a     []string
		aaaa  []string
		mx    []*net.MX
		ns    []*net.NS
		txt   []string
		caa   []CAARecord
		soa   *SOARecord
		cname string

		errA, errAAAA, errMX, errNS, errTXT error
	)

	wg.Add(8)
	go func() { defer wg.Done(); a, errA = resolver.LookupA(ctx, domain) }()
	go func() { defer wg.Done(); aaaa, errAAAA = resolver.LookupAAAA(ctx, domain) }()
	go func() { defer wg.Done(); mx, errMX = resolver.LookupMX(ctx, domain) }()
	go func() { defer wg.Done(); ns, errNS = resolver.LookupNS(ctx, domain) }()
	go func() { defer wg.Done(); txt, errTXT = resolver.LookupTXT(ctx, domain) }()
	go func() { defer wg.Done(); caa, _ = resolver.LookupCAA(ctx, domain) }()
	go func() { defer wg.Done(); soa, _ = resolver.LookupSOA(ctx, domain) }()
	go func() { defer wg.Done(); cname, _ = resolver.LookupCNAME(ctx, domain) }()
	wg.Wait()

	// If every primary lookup failed with a non-NXDOMAIN transport error, surface the error.
	if isFatalDNSErr(errA) && isFatalDNSErr(errAAAA) && isFatalDNSErr(errMX) && isFatalDNSErr(errNS) && isFatalDNSErr(errTXT) {
		return nil, errA
	}

	records := &DNSRecords{
		A:     a,
		AAAA:  aaaa,
		TXT:   txt,
		CAA:   caa,
		SOA:   soa,
		CNAME: cname,
	}
	for _, m := range mx {
		records.MX = append(records.MX, MXRecord{Host: m.Host, Priority: m.Pref})
	}
	for _, n := range ns {
		records.NS = append(records.NS, n.Host)
	}

	return records, nil
}

func isFatalDNSErr(err error) bool {
	if err == nil {
		return false
	}
	return !errors.Is(err, ErrNoRecord)
}

func systemResolver() string {
	config, err := mdns.ClientConfigFromFile("/etc/resolv.conf")
	if err == nil && len(config.Servers) > 0 {
		return net.JoinHostPort(config.Servers[0], config.Port)
	}
	return "8.8.8.8:53"
}

func minTTL(msg *mdns.Msg) uint32 {
	var min uint32 = 300
	found := false
	for _, rr := range msg.Answer {
		ttl := rr.Header().Ttl
		if !found || ttl < min {
			min = ttl
			found = true
		}
	}
	if min == 0 {
		min = 60
	}
	return min
}

func isTimeout(err error) bool {
	if err == nil {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "timeout") || strings.Contains(msg, "i/o timeout")
}

// --------------------------------------------------------------------------
// In-memory TTL Cache
// --------------------------------------------------------------------------

type dnsCacheEntry struct {
	msg       *mdns.Msg
	expiresAt time.Time
}

type dnsCache struct {
	mu       sync.RWMutex
	entries  map[string]dnsCacheEntry
	stopCh   chan struct{}
	stopOnce sync.Once
}

func newDNSCache() *dnsCache {
	c := &dnsCache{
		entries: make(map[string]dnsCacheEntry),
		stopCh:  make(chan struct{}),
	}
	go c.cleanup()
	return c
}

func (c *dnsCache) get(key string) (*mdns.Msg, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	entry, ok := c.entries[key]
	if !ok || time.Now().After(entry.expiresAt) {
		return nil, false
	}
	return entry.msg.Copy(), true
}

func (c *dnsCache) set(key string, msg *mdns.Msg, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[key] = dnsCacheEntry{
		msg:       msg.Copy(),
		expiresAt: time.Now().Add(ttl),
	}
}

func (c *dnsCache) cleanup() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-c.stopCh:
			return
		case <-ticker.C:
			c.mu.Lock()
			now := time.Now()
			for key, entry := range c.entries {
				if now.After(entry.expiresAt) {
					delete(c.entries, key)
				}
			}
			c.mu.Unlock()
		}
	}
}

func (c *dnsCache) close() {
	c.stopOnce.Do(func() {
		close(c.stopCh)
	})
}

// --------------------------------------------------------------------------
// Pluggable CacheBackend Adapter for DNSResolver
// --------------------------------------------------------------------------

type cachedResolver struct {
	next  DNSResolver
	cache CacheBackend
	ttl   time.Duration
}

func newCachedResolver(next DNSResolver, cache CacheBackend, ttl time.Duration) DNSResolver {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return &cachedResolver{next: next, cache: cache, ttl: ttl}
}

func cacheFetch[T any](ctx context.Context, c CacheBackend, key string, ttl time.Duration, fn func() (T, error)) (T, error) {
	var zero T
	if raw, err := c.Get(ctx, key); err == nil && len(raw) > 0 {
		var val T
		if json.Unmarshal(raw, &val) == nil {
			return val, nil
		}
	}
	val, err := fn()
	if err != nil {
		return zero, err
	}
	if raw, mErr := json.Marshal(val); mErr == nil {
		_ = c.Set(ctx, key, raw, ttl)
	}
	return val, nil
}

func (r *cachedResolver) LookupA(ctx context.Context, domain string) ([]string, error) {
	return cacheFetch(ctx, r.cache, "dns:A:"+domain, r.ttl, func() ([]string, error) {
		return r.next.LookupA(ctx, domain)
	})
}

func (r *cachedResolver) LookupAAAA(ctx context.Context, domain string) ([]string, error) {
	return cacheFetch(ctx, r.cache, "dns:AAAA:"+domain, r.ttl, func() ([]string, error) {
		return r.next.LookupAAAA(ctx, domain)
	})
}

func (r *cachedResolver) LookupMX(ctx context.Context, domain string) ([]*net.MX, error) {
	return cacheFetch(ctx, r.cache, "dns:MX:"+domain, r.ttl, func() ([]*net.MX, error) {
		return r.next.LookupMX(ctx, domain)
	})
}

func (r *cachedResolver) LookupNS(ctx context.Context, domain string) ([]*net.NS, error) {
	return cacheFetch(ctx, r.cache, "dns:NS:"+domain, r.ttl, func() ([]*net.NS, error) {
		return r.next.LookupNS(ctx, domain)
	})
}

func (r *cachedResolver) LookupTXT(ctx context.Context, domain string) ([]string, error) {
	return cacheFetch(ctx, r.cache, "dns:TXT:"+domain, r.ttl, func() ([]string, error) {
		return r.next.LookupTXT(ctx, domain)
	})
}

func (r *cachedResolver) LookupCAA(ctx context.Context, domain string) ([]CAARecord, error) {
	return cacheFetch(ctx, r.cache, "dns:CAA:"+domain, r.ttl, func() ([]CAARecord, error) {
		return r.next.LookupCAA(ctx, domain)
	})
}

func (r *cachedResolver) LookupSOA(ctx context.Context, domain string) (*SOARecord, error) {
	return cacheFetch(ctx, r.cache, "dns:SOA:"+domain, r.ttl, func() (*SOARecord, error) {
		return r.next.LookupSOA(ctx, domain)
	})
}

func (r *cachedResolver) LookupPTR(ctx context.Context, ip string) ([]string, error) {
	return cacheFetch(ctx, r.cache, "dns:PTR:"+ip, r.ttl, func() ([]string, error) {
		return r.next.LookupPTR(ctx, ip)
	})
}

func (r *cachedResolver) LookupCNAME(ctx context.Context, domain string) (string, error) {
	return cacheFetch(ctx, r.cache, "dns:CNAME:"+domain, r.ttl, func() (string, error) {
		return r.next.LookupCNAME(ctx, domain)
	})
}

func (r *cachedResolver) HasDNSSEC(ctx context.Context, domain string) (bool, error) {
	return cacheFetch(ctx, r.cache, "dns:DNSSEC:"+domain, r.ttl, func() (bool, error) {
		return r.next.HasDNSSEC(ctx, domain)
	})
}
