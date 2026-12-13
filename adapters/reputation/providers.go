package reputation

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	ms "github.com/meetsoni15/mailsentinel/pkg/mailsentinel"
)

const maxAdapterBody = 4 << 20 // 4 MiB

// --------------------------------------------------------------------------
// AbuseIPDB Adapter
// --------------------------------------------------------------------------

// AbuseIPDBProvider queries AbuseIPDB v2 API for IP abuse reports.
type AbuseIPDBProvider struct {
	apiKey     string
	baseURL    string
	httpClient *http.Client
}

// NewAbuseIPDB creates an AbuseIPDB provider. If apiKey is empty, Available() returns false.
func NewAbuseIPDB(apiKey string, timeout time.Duration) *AbuseIPDBProvider {
	return &AbuseIPDBProvider{
		apiKey:     strings.TrimSpace(apiKey),
		baseURL:    "https://api.abuseipdb.com/api/v2",
		httpClient: newSafeHTTPClient(timeout),
	}
}

func (p *AbuseIPDBProvider) Name() string    { return "abuseipdb" }
func (p *AbuseIPDBProvider) Available() bool { return p.apiKey != "" }
func (p *AbuseIPDBProvider) RateLimit() ms.RateLimit {
	return ms.RateLimit{RequestsPerSecond: 5, BurstSize: 5}
}

func (p *AbuseIPDBProvider) CheckDomain(_ context.Context, _ string) ([]ms.Finding, error) {
	return nil, nil // AbuseIPDB is IP-only
}

func (p *AbuseIPDBProvider) CheckIP(ctx context.Context, ip string) ([]ms.Finding, error) {
	if !p.Available() {
		return nil, ms.ErrProviderUnavailable
	}
	u := fmt.Sprintf("%s/check?ipAddress=%s&maxAgeInDays=90", strings.TrimRight(p.baseURL, "/"), url.QueryEscape(ip))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Key", p.apiKey)
	req.Header.Set("Accept", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ms.ErrProviderError, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, ms.ErrRateLimited
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%w: abuseipdb status %d", ms.ErrProviderError, resp.StatusCode)
	}

	var payload struct {
		Data struct {
			AbuseConfidenceScore int    `json:"abuseConfidenceScore"`
			TotalReports         int    `json:"totalReports"`
			UsageType            string `json:"usageType"`
			ISP                  string `json:"isp"`
			IsTor                bool   `json:"isTor"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAdapterBody)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("decode abuseipdb: %w", err)
	}

	now := time.Now().UTC()
	var findings []ms.Finding
	if payload.Data.IsTor {
		findings = append(findings, ms.Finding{
			ID:          "abuseipdb_tor_exit",
			Category:    ms.CategoryThreat,
			Severity:    ms.SeverityMedium,
			Title:       "IP identified as Tor exit node",
			Description: "AbuseIPDB flags this IP as a Tor exit node.",
			Evidence: []ms.Evidence{{
				Source: "abuseipdb", Key: "isTor", Value: "true", Timestamp: now,
			}},
			Confidence: 0.9,
			Timestamp:  now,
		})
	}
	if payload.Data.AbuseConfidenceScore >= 25 {
		sev := ms.SeverityMedium
		if payload.Data.AbuseConfidenceScore >= 75 {
			sev = ms.SeverityHigh
		}
		findings = append(findings, ms.Finding{
			ID:          "abuseipdb_abuse_reports",
			Category:    ms.CategoryThreat,
			Severity:    sev,
			Title:       "AbuseIPDB abuse history reported",
			Description: fmt.Sprintf("Abuse confidence score %d%% across %d reports (ISP: %s).", payload.Data.AbuseConfidenceScore, payload.Data.TotalReports, payload.Data.ISP),
			Evidence: []ms.Evidence{{
				Source:    "abuseipdb",
				Key:       "abuseConfidenceScore",
				Value:     fmt.Sprintf("%d", payload.Data.AbuseConfidenceScore),
				Timestamp: now,
			}},
			Confidence: 0.85,
			Timestamp:  now,
		})
	}
	return findings, nil
}

// --------------------------------------------------------------------------
// VirusTotal v3 Adapter
// --------------------------------------------------------------------------

// VirusTotalProvider queries VirusTotal API v3 for domain and IP analysis stats.
type VirusTotalProvider struct {
	apiKey     string
	baseURL    string
	httpClient *http.Client
}

// NewVirusTotal creates a VirusTotal provider.
func NewVirusTotal(apiKey string, timeout time.Duration) *VirusTotalProvider {
	return &VirusTotalProvider{
		apiKey:     strings.TrimSpace(apiKey),
		baseURL:    "https://www.virustotal.com/api/v3",
		httpClient: newSafeHTTPClient(timeout),
	}
}

func (p *VirusTotalProvider) Name() string    { return "virustotal" }
func (p *VirusTotalProvider) Available() bool { return p.apiKey != "" }
func (p *VirusTotalProvider) RateLimit() ms.RateLimit {
	// Public VT free tier is 4 req/min; conservative default.
	return ms.RateLimit{RequestsPerSecond: 0.5, BurstSize: 2}
}

func (p *VirusTotalProvider) CheckDomain(ctx context.Context, domain string) ([]ms.Finding, error) {
	return p.queryResource(ctx, "domains", domain)
}

func (p *VirusTotalProvider) CheckIP(ctx context.Context, ip string) ([]ms.Finding, error) {
	return p.queryResource(ctx, "ip_addresses", ip)
}

func (p *VirusTotalProvider) queryResource(ctx context.Context, kind, target string) ([]ms.Finding, error) {
	if !p.Available() {
		return nil, ms.ErrProviderUnavailable
	}
	u := fmt.Sprintf("%s/%s/%s", strings.TrimRight(p.baseURL, "/"), kind, url.PathEscape(target))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("x-apikey", p.apiKey)
	req.Header.Set("Accept", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ms.ErrProviderError, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, ms.ErrRateLimited
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%w: virustotal status %d", ms.ErrProviderError, resp.StatusCode)
	}

	var payload struct {
		Data struct {
			Attributes struct {
				LastAnalysisStats struct {
					Malicious  int `json:"malicious"`
					Suspicious int `json:"suspicious"`
					Harmless   int `json:"harmless"`
				} `json:"last_analysis_stats"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAdapterBody)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("decode virustotal: %w", err)
	}

	stats := payload.Data.Attributes.LastAnalysisStats
	now := time.Now().UTC()
	var findings []ms.Finding

	if stats.Malicious > 0 || stats.Suspicious > 0 {
		sev := ms.SeverityMedium
		if stats.Malicious >= 3 {
			sev = ms.SeverityCritical
		} else if stats.Malicious >= 1 {
			sev = ms.SeverityHigh
		}
		findings = append(findings, ms.Finding{
			ID:          "virustotal_detections",
			Category:    ms.CategoryThreat,
			Severity:    sev,
			Title:       "VirusTotal security vendor detections",
			Description: fmt.Sprintf("%d malicious and %d suspicious vendor detections reported for %s.", stats.Malicious, stats.Suspicious, target),
			Evidence: []ms.Evidence{{
				Source:    "virustotal",
				Key:       "last_analysis_stats",
				Value:     fmt.Sprintf("malicious=%d suspicious=%d harmless=%d", stats.Malicious, stats.Suspicious, stats.Harmless),
				Timestamp: now,
			}},
			Confidence: 0.85,
			Timestamp:  now,
		})
	}
	return findings, nil
}

// --------------------------------------------------------------------------
// Google Safe Browsing v4 Adapter
// --------------------------------------------------------------------------

// SafeBrowsingProvider checks domains against Google Safe Browsing v4 Lookup API.
type SafeBrowsingProvider struct {
	apiKey     string
	baseURL    string
	httpClient *http.Client
}

// NewSafeBrowsing creates a Google Safe Browsing provider.
func NewSafeBrowsing(apiKey string, timeout time.Duration) *SafeBrowsingProvider {
	return &SafeBrowsingProvider{
		apiKey:     strings.TrimSpace(apiKey),
		baseURL:    "https://safebrowsing.googleapis.com/v4",
		httpClient: newSafeHTTPClient(timeout),
	}
}

func (p *SafeBrowsingProvider) Name() string    { return "google_safebrowsing" }
func (p *SafeBrowsingProvider) Available() bool { return p.apiKey != "" }
func (p *SafeBrowsingProvider) RateLimit() ms.RateLimit {
	return ms.RateLimit{RequestsPerSecond: 5, BurstSize: 5}
}

func (p *SafeBrowsingProvider) CheckIP(_ context.Context, _ string) ([]ms.Finding, error) {
	return nil, nil
}

func (p *SafeBrowsingProvider) CheckDomain(ctx context.Context, domain string) ([]ms.Finding, error) {
	if !p.Available() {
		return nil, ms.ErrProviderUnavailable
	}

	reqBody := map[string]any{
		"client": map[string]string{
			"clientId":      "mailsentinel",
			"clientVersion": "1.0.0",
		},
		"threatInfo": map[string]any{
			"threatTypes":      []string{"MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"},
			"platformTypes":    []string{"ANY_PLATFORM"},
			"threatEntryTypes": []string{"URL"},
			"threatEntries": []map[string]string{
				{"url": "https://" + domain + "/"},
				{"url": "http://" + domain + "/"},
			},
		},
	}
	rawBody, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}

	u := fmt.Sprintf("%s/threatMatches:find?key=%s", strings.TrimRight(p.baseURL, "/"), url.QueryEscape(p.apiKey))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(rawBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ms.ErrProviderError, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, ms.ErrRateLimited
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%w: safebrowsing status %d", ms.ErrProviderError, resp.StatusCode)
	}

	var payload struct {
		Matches []struct {
			ThreatType string `json:"threatType"`
		} `json:"matches"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAdapterBody)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("decode safebrowsing: %w", err)
	}

	now := time.Now().UTC()
	var findings []ms.Finding
	for _, m := range payload.Matches {
		findings = append(findings, ms.Finding{
			ID:          "safebrowsing_threat_match",
			Category:    ms.CategoryThreat,
			Severity:    ms.SeverityCritical,
			Title:       "Google Safe Browsing threat match",
			Description: fmt.Sprintf("Domain %s matched Safe Browsing threat type %s.", domain, m.ThreatType),
			Evidence: []ms.Evidence{{
				Source: "google_safebrowsing", Key: "threatType", Value: m.ThreatType, Timestamp: now,
			}},
			Confidence: 0.95,
			Timestamp:  now,
		})
	}
	return findings, nil
}

// --------------------------------------------------------------------------
// URLhaus (abuse.ch) Adapter
// --------------------------------------------------------------------------

// URLhausProvider queries abuse.ch URLhaus host endpoint.
type URLhausProvider struct {
	authKey    string // optional Auth-Key for URLhaus API
	baseURL    string
	httpClient *http.Client
}

// NewURLhaus creates a URLhaus provider.
func NewURLhaus(authKey string, timeout time.Duration) *URLhausProvider {
	return &URLhausProvider{
		authKey:    strings.TrimSpace(authKey),
		baseURL:    "https://urlhaus-api.abuse.ch/v1",
		httpClient: newSafeHTTPClient(timeout),
	}
}

func (p *URLhausProvider) Name() string    { return "urlhaus" }
func (p *URLhausProvider) Available() bool { return true }
func (p *URLhausProvider) RateLimit() ms.RateLimit {
	return ms.RateLimit{RequestsPerSecond: 2, BurstSize: 2}
}

func (p *URLhausProvider) CheckDomain(ctx context.Context, domain string) ([]ms.Finding, error) {
	return p.queryHost(ctx, domain)
}

func (p *URLhausProvider) CheckIP(ctx context.Context, ip string) ([]ms.Finding, error) {
	return p.queryHost(ctx, ip)
}

func (p *URLhausProvider) queryHost(ctx context.Context, host string) ([]ms.Finding, error) {
	form := url.Values{}
	form.Set("host", host)

	u := strings.TrimRight(p.baseURL, "/") + "/host/"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if p.authKey != "" {
		req.Header.Set("Auth-Key", p.authKey)
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ms.ErrProviderError, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, ms.ErrRateLimited
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%w: urlhaus status %d", ms.ErrProviderError, resp.StatusCode)
	}

	var payload struct {
		QueryStatus string `json:"query_status"`
		URLCount    int    `json:"url_count"`
		Blacklists  struct {
			SpamhausDBL string `json:"spamhaus_dbl"`
			SURBL       string `json:"surbl"`
		} `json:"blacklists"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAdapterBody)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("decode urlhaus: %w", err)
	}

	if payload.QueryStatus != "ok" || payload.URLCount == 0 {
		return nil, nil
	}

	now := time.Now().UTC()
	return []ms.Finding{{
		ID:          "urlhaus_malicious_urls",
		Category:    ms.CategoryThreat,
		Severity:    ms.SeverityHigh,
		Title:       "URLhaus malware distribution host",
		Description: fmt.Sprintf("URLhaus tracks %d malicious URLs hosted on %s.", payload.URLCount, host),
		Evidence: []ms.Evidence{{
			Source: "urlhaus", Key: "url_count", Value: fmt.Sprintf("%d", payload.URLCount), Timestamp: now,
		}},
		Confidence: 0.9,
		Timestamp:  now,
	}}, nil
}

// --------------------------------------------------------------------------
// OpenPhish Feed Adapter
// --------------------------------------------------------------------------

// OpenPhishProvider checks domains against an OpenPhish phishing feed with local caching.
type OpenPhishProvider struct {
	feedURL    string
	httpClient *http.Client
	refreshTTL time.Duration

	mu       sync.RWMutex
	domains  map[string]bool
	loadedAt time.Time
}

// NewOpenPhish creates an OpenPhish feed provider.
func NewOpenPhish(feedURL string, timeout time.Duration) *OpenPhishProvider {
	if feedURL == "" {
		feedURL = "https://openphish.com/feed.txt"
	}
	return &OpenPhishProvider{
		feedURL:    feedURL,
		httpClient: newSafeHTTPClient(timeout),
		refreshTTL: 1 * time.Hour,
		domains:    make(map[string]bool),
	}
}

func (p *OpenPhishProvider) Name() string    { return "openphish" }
func (p *OpenPhishProvider) Available() bool { return p.feedURL != "" }
func (p *OpenPhishProvider) RateLimit() ms.RateLimit {
	return ms.RateLimit{RequestsPerSecond: 1, BurstSize: 2}
}

func (p *OpenPhishProvider) CheckIP(_ context.Context, _ string) ([]ms.Finding, error) {
	return nil, nil
}

func (p *OpenPhishProvider) CheckDomain(ctx context.Context, domain string) ([]ms.Finding, error) {
	if err := p.ensureFeed(ctx); err != nil {
		return nil, err
	}
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	p.mu.RLock()
	matched := p.domains[d]
	p.mu.RUnlock()

	if !matched {
		return nil, nil
	}
	now := time.Now().UTC()
	return []ms.Finding{{
		ID:          "openphish_feed_match",
		Category:    ms.CategoryThreat,
		Severity:    ms.SeverityCritical,
		Title:       "Domain listed in OpenPhish phishing feed",
		Description: fmt.Sprintf("Domain %s appears in active OpenPhish phishing URLs.", d),
		Evidence: []ms.Evidence{{
			Source: "openphish", Key: "domain", Value: d, Timestamp: now,
		}},
		Confidence: 0.9,
		Timestamp:  now,
	}}, nil
}

func (p *OpenPhishProvider) ensureFeed(ctx context.Context) error {
	p.mu.RLock()
	fresh := len(p.domains) > 0 && time.Since(p.loadedAt) < p.refreshTTL
	p.mu.RUnlock()
	if fresh {
		return nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.feedURL, nil)
	if err != nil {
		return err
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ms.ErrProviderError, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%w: openphish status %d", ms.ErrProviderError, resp.StatusCode)
	}

	next := make(map[string]bool)
	scanner := bufio.NewScanner(io.LimitReader(resp.Body, maxAdapterBody))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if u, err := url.Parse(line); err == nil && u.Hostname() != "" {
			next[strings.ToLower(u.Hostname())] = true
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}

	p.mu.Lock()
	p.domains = next
	p.loadedAt = time.Now()
	p.mu.Unlock()
	return nil
}

// --------------------------------------------------------------------------
// Spamhaus DQS Adapter (Domain Query Service)
// --------------------------------------------------------------------------

// SpamhausDQSProvider queries Spamhaus DBL via an authenticated DQS key
// (subject to Spamhaus Data Query Service licensing and access terms).
type SpamhausDQSProvider struct {
	dqsKey   string
	resolver ms.DNSResolver
}

// NewSpamhausDQS creates a Spamhaus DQS provider. Requires a valid DQS key.
func NewSpamhausDQS(dqsKey string, resolver ms.DNSResolver) *SpamhausDQSProvider {
	return &SpamhausDQSProvider{
		dqsKey:   strings.TrimSpace(dqsKey),
		resolver: resolver,
	}
}

func (p *SpamhausDQSProvider) Name() string { return "spamhaus_dqs" }
func (p *SpamhausDQSProvider) Available() bool {
	return p.dqsKey != "" && p.resolver != nil
}
func (p *SpamhausDQSProvider) RateLimit() ms.RateLimit {
	return ms.RateLimit{RequestsPerSecond: 10, BurstSize: 10}
}

func (p *SpamhausDQSProvider) CheckDomain(ctx context.Context, domain string) ([]ms.Finding, error) {
	if !p.Available() {
		return nil, ms.ErrProviderUnavailable
	}
	query := fmt.Sprintf("%s.%s.dbl.dq.spamhaus.net", strings.ToLower(strings.TrimSuffix(domain, ".")), p.dqsKey)
	addrs, err := p.resolver.LookupA(ctx, query)
	if err != nil || len(addrs) == 0 {
		return nil, nil
	}
	now := time.Now().UTC()
	return []ms.Finding{{
		ID:          "spamhaus_dbl_listed",
		Category:    ms.CategoryThreat,
		Severity:    ms.SeverityHigh,
		Title:       "Domain listed on Spamhaus DBL",
		Description: fmt.Sprintf("Spamhaus DQS DBL returned %s for %s.", strings.Join(addrs, ","), domain),
		Evidence: []ms.Evidence{{
			Source: "spamhaus_dqs", Key: "return_code", Value: strings.Join(addrs, ","), Timestamp: now,
		}},
		Confidence: 0.9,
		Timestamp:  now,
	}}, nil
}

func (p *SpamhausDQSProvider) CheckIP(_ context.Context, _ string) ([]ms.Finding, error) {
	return nil, nil
}
