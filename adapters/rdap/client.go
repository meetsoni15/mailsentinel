// Package rdap implements an SSRF-safe, rate-limited RDAP client supporting
// IANA bootstrap discovery, domain registration queries, and IP network/ASN queries.
package rdap

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	ms "github.com/meetsoni15/mailsentinel/pkg/mailsentinel"
)

const (
	defaultDNSBootstrapURL  = "https://data.iana.org/rdap/dns.json"
	defaultIPv4BootstrapURL = "https://data.iana.org/rdap/ipv4.json"
	defaultIPv6BootstrapURL = "https://data.iana.org/rdap/ipv6.json"
	maxResponseBytes        = 2 << 20 // 2 MiB
)

// Client implements mailsentinel.RDAPClient.
type Client struct {
	httpClient       *http.Client
	dnsBootstrapURL  string
	ipv4BootstrapURL string
	ipv6BootstrapURL string
	cache            ms.CacheBackend
	cacheTTL         time.Duration
	rateLimit        time.Duration

	mu          sync.Mutex
	lastRequest time.Time
	dnsMap      map[string]string // tld -> base RDAP URL
	dnsLoadedAt time.Time
	ipv4Entries []cidrBootstrapEntry
	ipv4At      time.Time
	ipv6Entries []cidrBootstrapEntry
	ipv6At      time.Time
	memCache    map[string]memEntry
}

type cidrBootstrapEntry struct {
	net   *net.IPNet
	bases []string
}

type memEntry struct {
	data      []byte
	expiresAt time.Time
}

// Option configures a Client.
type Option func(*Client)

// WithTimeout sets the HTTP timeout for RDAP queries.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.httpClient = newSafeHTTPClient(d, false)
		}
	}
}

// WithCache attaches an optional CacheBackend for RDAP responses.
func WithCache(cache ms.CacheBackend, ttl time.Duration) Option {
	return func(c *Client) {
		c.cache = cache
		if ttl > 0 {
			c.cacheTTL = ttl
		}
	}
}

// WithRateLimit sets the minimum interval between outbound RDAP requests.
func WithRateLimit(interval time.Duration) Option {
	return func(c *Client) {
		if interval >= 0 {
			c.rateLimit = interval
		}
	}
}

// WithBootstrapURLs overrides the IANA RDAP bootstrap endpoints (useful for mirrors or tests).
func WithBootstrapURLs(dnsURL, ipv4URL, ipv6URL string) Option {
	return func(c *Client) {
		if dnsURL != "" {
			c.dnsBootstrapURL = dnsURL
		}
		if ipv4URL != "" {
			c.ipv4BootstrapURL = ipv4URL
		}
		if ipv6URL != "" {
			c.ipv6BootstrapURL = ipv6URL
		}
	}
}

// withHTTPClient overrides the HTTP client (used by unit tests with httptest.Server).
func withHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// NewClient initializes a new RDAP Client.
func NewClient(opts ...Option) *Client {
	c := &Client{
		httpClient:       newSafeHTTPClient(10*time.Second, false),
		dnsBootstrapURL:  defaultDNSBootstrapURL,
		ipv4BootstrapURL: defaultIPv4BootstrapURL,
		ipv6BootstrapURL: defaultIPv6BootstrapURL,
		cacheTTL:         6 * time.Hour,
		rateLimit:        250 * time.Millisecond,
		memCache:         make(map[string]memEntry),
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// LookupDomain retrieves domain registration metadata via RDAP.
func (c *Client) LookupDomain(ctx context.Context, domain string) (*ms.RDAPInfo, error) {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" {
		return nil, ms.ErrInvalidDomain
	}

	cacheKey := "rdap:domain:" + domain
	if cached, ok := c.getCached(ctx, cacheKey); ok {
		var info ms.RDAPInfo
		if json.Unmarshal(cached, &info) == nil {
			return &info, nil
		}
	}

	baseURL, err := c.findDomainServer(ctx, domain)
	if err != nil {
		return nil, err
	}

	endpoint := strings.TrimRight(baseURL, "/") + "/domain/" + url.PathEscape(domain)
	body, err := c.fetchJSON(ctx, endpoint)
	if err != nil {
		return nil, err
	}

	info, err := parseDomainRDAP(body)
	if err != nil {
		return nil, err
	}
	if info.DomainName == "" {
		info.DomainName = domain
	}

	if encoded, mErr := json.Marshal(info); mErr == nil {
		c.setCached(ctx, cacheKey, encoded)
	}

	return info, nil
}

// LookupIP retrieves IP network and ASN metadata via RDAP.
func (c *Client) LookupIP(ctx context.Context, ipStr string) (*ms.IPNetworkInfo, error) {
	parsed := net.ParseIP(strings.TrimSpace(ipStr))
	if parsed == nil {
		return nil, ms.ErrInvalidIP
	}
	canonical := parsed.String()

	cacheKey := "rdap:ip:" + canonical
	if cached, ok := c.getCached(ctx, cacheKey); ok {
		var info ms.IPNetworkInfo
		if json.Unmarshal(cached, &info) == nil {
			return &info, nil
		}
	}

	baseURL, err := c.findIPServer(ctx, parsed)
	if err != nil {
		return nil, err
	}

	endpoint := strings.TrimRight(baseURL, "/") + "/ip/" + url.PathEscape(canonical)
	body, err := c.fetchJSON(ctx, endpoint)
	if err != nil {
		return nil, err
	}

	info, err := parseIPRDAP(canonical, body)
	if err != nil {
		return nil, err
	}

	if encoded, mErr := json.Marshal(info); mErr == nil {
		c.setCached(ctx, cacheKey, encoded)
	}

	return info, nil
}

func (c *Client) waitRateLimit(ctx context.Context) error {
	if c.rateLimit <= 0 {
		return nil
	}
	c.mu.Lock()
	wait := time.Until(c.lastRequest.Add(c.rateLimit))
	if wait <= 0 {
		c.lastRequest = time.Now()
		c.mu.Unlock()
		return nil
	}
	c.lastRequest = time.Now().Add(wait)
	c.mu.Unlock()

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c *Client) fetchJSON(ctx context.Context, rawURL string) ([]byte, error) {
	if err := c.waitRateLimit(ctx); err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "MailSentinel-RDAP/1.0")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("rdap request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, fmt.Errorf("%w: rdap server returned 429", ms.ErrRateLimited)
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%w: rdap record not found", ms.ErrNoRecord)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("rdap status %d from %s", resp.StatusCode, rawURL)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("read rdap body: %w", err)
	}
	return body, nil
}

func (c *Client) findDomainServer(ctx context.Context, domain string) (string, error) {
	c.mu.Lock()
	needsLoad := c.dnsMap == nil || time.Since(c.dnsLoadedAt) > 24*time.Hour
	c.mu.Unlock()

	if needsLoad {
		body, err := c.fetchJSON(ctx, c.dnsBootstrapURL)
		if err != nil {
			return "", fmt.Errorf("rdap dns bootstrap: %w", err)
		}
		var boot struct {
			Services [][][]string `json:"services"`
		}
		if err := json.Unmarshal(body, &boot); err != nil {
			return "", fmt.Errorf("parse rdap dns bootstrap: %w", err)
		}
		m := make(map[string]string)
		for _, svc := range boot.Services {
			if len(svc) < 2 || len(svc[1]) == 0 {
				continue
			}
			base := svc[1][0]
			for _, tld := range svc[0] {
				m[strings.ToLower(tld)] = base
			}
		}
		c.mu.Lock()
		c.dnsMap = m
		c.dnsLoadedAt = time.Now()
		c.mu.Unlock()
	}

	labels := strings.Split(domain, ".")
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := 0; i < len(labels); i++ {
		candidate := strings.Join(labels[i:], ".")
		if base, ok := c.dnsMap[candidate]; ok {
			return base, nil
		}
	}
	return "", fmt.Errorf("%w: no RDAP server for domain %s", ms.ErrProviderUnavailable, domain)
}

func (c *Client) findIPServer(ctx context.Context, ip net.IP) (string, error) {
	isV4 := ip.To4() != nil

	c.mu.Lock()
	var entries []cidrBootstrapEntry
	var loadedAt time.Time
	var bootURL string
	if isV4 {
		entries = c.ipv4Entries
		loadedAt = c.ipv4At
		bootURL = c.ipv4BootstrapURL
	} else {
		entries = c.ipv6Entries
		loadedAt = c.ipv6At
		bootURL = c.ipv6BootstrapURL
	}
	needsLoad := len(entries) == 0 || time.Since(loadedAt) > 24*time.Hour
	c.mu.Unlock()

	if needsLoad {
		body, err := c.fetchJSON(ctx, bootURL)
		if err != nil {
			return "", fmt.Errorf("rdap ip bootstrap: %w", err)
		}
		var boot struct {
			Services [][][]string `json:"services"`
		}
		if err := json.Unmarshal(body, &boot); err != nil {
			return "", fmt.Errorf("parse rdap ip bootstrap: %w", err)
		}
		parsedEntries := make([]cidrBootstrapEntry, 0, len(boot.Services))
		for _, svc := range boot.Services {
			if len(svc) < 2 || len(svc[1]) == 0 {
				continue
			}
			for _, cidrStr := range svc[0] {
				_, ipNet, err := net.ParseCIDR(cidrStr)
				if err == nil {
					parsedEntries = append(parsedEntries, cidrBootstrapEntry{
						net:   ipNet,
						bases: svc[1],
					})
				}
			}
		}

		c.mu.Lock()
		if isV4 {
			c.ipv4Entries = parsedEntries
			c.ipv4At = time.Now()
		} else {
			c.ipv6Entries = parsedEntries
			c.ipv6At = time.Now()
		}
		entries = parsedEntries
		c.mu.Unlock()
	}

	for _, entry := range entries {
		if entry.net.Contains(ip) && len(entry.bases) > 0 {
			return entry.bases[0], nil
		}
	}
	return "", fmt.Errorf("%w: no RDAP server for IP %s", ms.ErrProviderUnavailable, ip.String())
}

func (c *Client) getCached(ctx context.Context, key string) ([]byte, bool) {
	if c.cache != nil {
		if raw, err := c.cache.Get(ctx, key); err == nil && len(raw) > 0 {
			return raw, true
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.memCache[key]
	if !ok || time.Now().After(entry.expiresAt) {
		return nil, false
	}
	return entry.data, true
}

func (c *Client) setCached(ctx context.Context, key string, val []byte) {
	if c.cache != nil {
		_ = c.cache.Set(ctx, key, val, c.cacheTTL)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.memCache[key] = memEntry{
		data:      append([]byte(nil), val...),
		expiresAt: time.Now().Add(c.cacheTTL),
	}
}

// --------------------------------------------------------------------------
// RDAP JSON Response Parsing
// --------------------------------------------------------------------------

type rdapDomainResp struct {
	LDHName     string   `json:"ldhName"`
	Status      []string `json:"status"`
	Nameservers []struct {
		LDHName string `json:"ldhName"`
	} `json:"nameservers"`
	Events []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
	Entities  []rdapEntity `json:"entities"`
	SecureDNS *struct {
		DelegationSigned bool `json:"delegationSigned"`
	} `json:"secureDNS"`
}

type rdapEntity struct {
	Handle     string   `json:"handle"`
	Roles      []string `json:"roles"`
	VCardArray []any    `json:"vcardArray"`
}

func parseDomainRDAP(raw []byte) (*ms.RDAPInfo, error) {
	var resp rdapDomainResp
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("parse domain rdap: %w", err)
	}

	info := &ms.RDAPInfo{
		DomainName: strings.ToLower(resp.LDHName),
		Status:     resp.Status,
	}

	for _, ns := range resp.Nameservers {
		if ns.LDHName != "" {
			info.Nameservers = append(info.Nameservers, strings.ToLower(ns.LDHName))
		}
	}

	if resp.SecureDNS != nil {
		info.DNSSEC = resp.SecureDNS.DelegationSigned
	}

	for _, ev := range resp.Events {
		t, err := parseRDAPTime(ev.Date)
		if err != nil {
			continue
		}
		switch strings.ToLower(ev.Action) {
		case "registration":
			info.RegistrationDate = &t
			days := int(time.Since(t).Hours() / 24)
			if days < 0 {
				days = 0
			}
			info.DomainAgeDays = days
		case "expiration":
			info.ExpirationDate = &t
		case "last changed", "last update of rdap database":
			if info.LastChanged == nil {
				info.LastChanged = &t
			}
		}
	}

	for _, ent := range resp.Entities {
		for _, role := range ent.Roles {
			if strings.EqualFold(role, "registrar") {
				if fn := extractVCardFN(ent.VCardArray); fn != "" {
					info.RegistrarName = fn
					break
				}
			}
		}
		if info.RegistrarName != "" {
			break
		}
	}

	return info, nil
}

type rdapIPResp struct {
	Handle       string `json:"handle"`
	Name         string `json:"name"`
	Country      string `json:"country"`
	StartAddress string `json:"startAddress"`
	EndAddress   string `json:"endAddress"`
	CIDR0        []struct {
		V4Prefix string `json:"v4prefix"`
		V6Prefix string `json:"v6prefix"`
		Length   int    `json:"length"`
	} `json:"cidr0_cidrs"`
	OriginAutnums []uint32     `json:"arin_originas0_originautnums"`
	Entities      []rdapEntity `json:"entities"`
}

func parseIPRDAP(ip string, raw []byte) (*ms.IPNetworkInfo, error) {
	var resp rdapIPResp
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("parse ip rdap: %w", err)
	}

	info := &ms.IPNetworkInfo{
		IP:      ip,
		Name:    resp.Name,
		Country: resp.Country,
	}

	for _, c := range resp.CIDR0 {
		if c.V4Prefix != "" {
			info.NetworkCIDR = fmt.Sprintf("%s/%d", c.V4Prefix, c.Length)
			break
		}
		if c.V6Prefix != "" {
			info.NetworkCIDR = fmt.Sprintf("%s/%d", c.V6Prefix, c.Length)
			break
		}
	}
	if info.NetworkCIDR == "" && resp.Handle != "" {
		info.NetworkCIDR = resp.Handle
	}

	var asnNum uint32
	if len(resp.OriginAutnums) > 0 {
		asnNum = resp.OriginAutnums[0]
	}

	var orgName string
	for _, ent := range resp.Entities {
		if fn := extractVCardFN(ent.VCardArray); fn != "" {
			orgName = fn
			break
		}
		if asnNum == 0 && strings.HasPrefix(strings.ToUpper(ent.Handle), "AS") {
			if parsed, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(ent.Handle), "AS"), 10, 32); err == nil {
				asnNum = uint32(parsed)
			}
		}
	}

	if asnNum > 0 || orgName != "" || resp.Name != "" {
		if orgName == "" {
			orgName = resp.Name
		}
		info.ASN = &ms.ASNInfo{
			Number:  asnNum,
			Name:    orgName,
			Country: resp.Country,
			Network: info.NetworkCIDR,
		}
	}

	return info, nil
}

func parseRDAPTime(s string) (time.Time, error) {
	formats := []string{
		time.RFC3339,
		time.RFC3339Nano,
		"2006-01-02T15:04:05Z",
		"2006-01-02",
	}
	for _, f := range formats {
		if t, err := time.Parse(f, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized rdap time: %s", s)
}

func extractVCardFN(vcard []any) string {
	if len(vcard) < 2 {
		return ""
	}
	props, ok := vcard[1].([]any)
	if !ok {
		return ""
	}
	for _, p := range props {
		arr, ok := p.([]any)
		if !ok || len(arr) < 4 {
			continue
		}
		if name, ok := arr[0].(string); ok && strings.EqualFold(name, "fn") {
			if val, ok := arr[3].(string); ok {
				return strings.TrimSpace(val)
			}
		}
	}
	return ""
}
