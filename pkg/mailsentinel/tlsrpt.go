package mailsentinel

import (
	"context"
	"strings"
	"time"
)

func (s *Scanner) analyzeTLSRPT(ctx context.Context, domain string) (*TLSRPTResult, error) {
	start := time.Now()
	result := &TLSRPTResult{
		Domain: domain,
		Metadata: CheckMetadata{
			CheckedAt: time.Now(),
		},
	}

	queryDomain := "_smtp._tls." + domain
	txtRecords, err := s.resolver.LookupTXT(ctx, queryDomain)
	if err != nil {
		result.Valid = false
		result.Findings = append(result.Findings, Finding{
			ID:          "tlsrpt_no_record",
			Category:    CategoryTLSRPT,
			Severity:    SeverityInfo,
			Title:       "No TLS-RPT record found",
			Description: "SMTP TLS Reporting (RFC 8460) is not published.",
			Confidence:  0.85,
			Timestamp:   time.Now(),
		})
		result.Metadata.DurationMs = time.Since(start).Milliseconds()
		return result, nil
	}

	for _, txt := range txtRecords {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(txt)), "v=tlsrptv1") {
			result.Record = txt
			break
		}
	}

	if result.Record == "" {
		result.Valid = false
		result.Metadata.DurationMs = time.Since(start).Milliseconds()
		return result, nil
	}

	result.Valid = true
	result.Version = "TLSRPTv1"

	for _, part := range strings.Split(result.Record, ";") {
		part = strings.TrimSpace(part)
		if eqIdx := strings.Index(part, "="); eqIdx >= 0 {
			k := strings.TrimSpace(strings.ToLower(part[:eqIdx]))
			v := strings.TrimSpace(part[eqIdx+1:])
			if k == "rua" {
				for _, uri := range strings.Split(v, ",") {
					result.RUAs = append(result.RUAs, strings.TrimSpace(uri))
				}
			}
		}
	}

	result.Metadata.DurationMs = time.Since(start).Milliseconds()
	return result, nil
}
