package mailsentinel

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// DefaultDNSBLs returns standard DNS-based blocklists used for sender IP checks.
// Note: Public DNS resolvers can trigger rate/policy responses (127.255.255.x) on
// some zones such as Spamhaus ZEN; those policy codes are filtered out and never
// treated as listings.
func DefaultDNSBLs() []DNSBLConfig {
	return []DNSBLConfig{
		{Name: "Spamhaus ZEN", Zone: "zen.spamhaus.org", Reference: "https://check.spamhaus.org/"},
		{Name: "Barracuda BRBL", Zone: "b.barracudacentral.org", Reference: "https://www.barracudacentral.org/lookups"},
		{Name: "SpamCop", Zone: "bl.spamcop.net", Reference: "https://www.spamcop.net/bl.shtml"},
		{Name: "SORBS", Zone: "dnsbl.sorbs.net", Reference: "https://www.sorbs.net/"},
	}
}

// checkDNSBLs queries configured DNSBL zones concurrently for the given IP.
func (s *Scanner) checkDNSBLs(ctx context.Context, ip string, zones []DNSBLConfig) ([]BlacklistResult, []Finding) {
	if len(zones) == 0 {
		return nil, nil
	}

	reversed, err := reverseIPForDNSBL(ip)
	if err != nil {
		return nil, nil
	}

	now := time.Now().UTC()
	results := make([]BlacklistResult, len(zones))
	var wg sync.WaitGroup
	sem := make(chan struct{}, maxInt(1, s.cfg.concurrency))

	for i, z := range zones {
		wg.Add(1)
		go func(idx int, cfg DNSBLConfig) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[idx] = BlacklistResult{Provider: cfg.Name, Reference: cfg.Reference}
				return
			}

			queryHost := reversed + "." + strings.TrimSuffix(cfg.Zone, ".")
			addrs, lookupErr := s.resolver.LookupA(ctx, queryHost)
			res := BlacklistResult{
				Provider:  cfg.Name,
				Reference: cfg.Reference,
			}

			if lookupErr == nil && len(addrs) > 0 {
				// Filter out DNSBL query-error / open-resolver policy codes (e.g., 127.255.255.252/254/255).
				var validCodes []string
				for _, addr := range addrs {
					if !isDNSBLPolicyErrorCode(addr) {
						validCodes = append(validCodes, addr)
					}
				}
				if len(validCodes) > 0 {
					res.Listed = true
					res.ReturnCode = strings.Join(validCodes, ",")
					res.Reason = interpretDNSBLCode(cfg.Zone, validCodes[0])
				} else {
					res.Reason = "resolver blocked or rate-limited by DNSBL policy (" + strings.Join(addrs, ",") + ")"
				}
			} else if lookupErr != nil && !errors.Is(lookupErr, ErrNoRecord) {
				res.Reason = "lookup error: " + lookupErr.Error()
			}

			results[idx] = res
		}(i, z)
	}
	wg.Wait()

	var findings []Finding
	listedCount := 0
	for _, r := range results {
		if !r.Listed {
			continue
		}
		listedCount++
		findings = append(findings, Finding{
			ID:          "ip_dnsbl_listed",
			Category:    CategoryIP,
			Severity:    SeverityMedium,
			Title:       fmt.Sprintf("IP listed on %s", r.Provider),
			Description: fmt.Sprintf("IP %s returned DNSBL code %s (%s). A single DNSBL listing is an indicator of risk, not proof of malicious activity.", ip, r.ReturnCode, r.Reason),
			Evidence: []Evidence{{
				Source:    r.Provider,
				Key:       "return_code",
				Value:     r.ReturnCode,
				Timestamp: now,
			}},
			Confidence:     0.75,
			Recommendation: "Investigate outbound mail logs and request delisting if false positive or remediated.",
			Limitations: []string{
				"DNSBL listings can affect shared hosting/NAT IPs or lag behind remediation.",
			},
			Timestamp: now,
		})
	}

	if listedCount >= 2 {
		findings = append(findings, Finding{
			ID:          "ip_multi_dnsbl_listed",
			Category:    CategoryIP,
			Severity:    SeverityHigh,
			Title:       "IP listed on multiple independent DNSBLs",
			Description: fmt.Sprintf("IP %s is listed on %d of %d checked DNSBLs, indicating elevated abuse/spam risk.", ip, listedCount, len(results)),
			Confidence:  0.85,
			Timestamp:   now,
		})
	}

	return results, findings
}

func reverseIPForDNSBL(ipStr string) (string, error) {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return "", ErrInvalidIP
	}
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d", v4[3], v4[2], v4[1], v4[0]), nil
	}
	v6 := ip.To16()
	if v6 == nil {
		return "", ErrInvalidIP
	}
	hexStr := hex.EncodeToString(v6)
	nibbles := make([]string, 0, len(hexStr))
	for i := len(hexStr) - 1; i >= 0; i-- {
		nibbles = append(nibbles, string(hexStr[i]))
	}
	return strings.Join(nibbles, "."), nil
}

func isDNSBLPolicyErrorCode(addr string) bool {
	// Spamhaus returns 127.255.255.252 (typing error), .254 (public resolver query), .255 (excessive queries).
	return strings.HasPrefix(addr, "127.255.255.")
}

func interpretDNSBLCode(zone, code string) string {
	if strings.Contains(zone, "spamhaus") {
		switch code {
		case "127.0.0.2":
			return "SBL: direct spam source"
		case "127.0.0.3":
			return "SBL CSS: snowshoe/spam sender"
		case "127.0.0.4", "127.0.0.5", "127.0.0.6", "127.0.0.7":
			return "XBL: exploited/compromised host"
		case "127.0.0.10", "127.0.0.11":
			return "PBL: end-user/dynamic IP not expected to send direct mail"
		}
	}
	return "listed in DNSBL"
}

func classifyIP(listedCount int, repFindings []Finding) IPClassification {
	confirmedCount := 0
	for _, f := range repFindings {
		if f.Severity == SeverityCritical || (f.Severity == SeverityHigh && f.Confidence >= 0.85) {
			confirmedCount++
		}
	}
	if confirmedCount >= 2 || (confirmedCount >= 1 && listedCount >= 2) {
		return IPClassConfirmedMalicious
	}
	if listedCount >= 2 || confirmedCount == 1 {
		return IPClassSuspicious
	}
	if listedCount == 1 {
		return IPClassListed
	}
	return IPClassClean
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
