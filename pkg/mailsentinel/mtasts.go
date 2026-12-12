package mailsentinel

import (
	"context"
	"fmt"
	"strings"
	"time"
)

func (s *Scanner) analyzeMTASTS(ctx context.Context, domain string) (*MTASTSResult, error) {
	start := time.Now()
	result := &MTASTSResult{
		Domain: domain,
		Metadata: CheckMetadata{
			CheckedAt: time.Now(),
		},
	}

	queryDomain := "_mta-sts." + domain
	txtRecords, err := s.resolver.LookupTXT(ctx, queryDomain)
	if err != nil {
		result.Valid = false
		result.Findings = append(result.Findings, Finding{
			ID:          "mtasts_no_record",
			Category:    CategoryMTASTS,
			Severity:    SeverityInfo,
			Title:       "No MTA-STS DNS indicator found",
			Description: "MTA-STS (RFC 8461) record is not published.",
			Confidence:  0.85,
			Timestamp:   time.Now(),
		})
		result.Metadata.DurationMs = time.Since(start).Milliseconds()
		return result, nil
	}

	for _, txt := range txtRecords {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(txt)), "v=stsv1") {
			result.DNSRecord = txt
			break
		}
	}

	if result.DNSRecord == "" {
		result.Valid = false
		result.Metadata.DurationMs = time.Since(start).Milliseconds()
		return result, nil
	}

	result.Valid = true
	for _, part := range strings.Split(result.DNSRecord, ";") {
		part = strings.TrimSpace(part)
		if eqIdx := strings.Index(part, "="); eqIdx >= 0 {
			k := strings.TrimSpace(strings.ToLower(part[:eqIdx]))
			v := strings.TrimSpace(part[eqIdx+1:])
			if k == "id" {
				result.PolicyID = v
			}
		}
	}

	result.PolicyURL = fmt.Sprintf("https://mta-sts.%s/.well-known/mta-sts.txt", domain)
	result.Metadata.DurationMs = time.Since(start).Milliseconds()
	return result, nil
}
