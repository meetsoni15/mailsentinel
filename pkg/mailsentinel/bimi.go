package mailsentinel

import (
	"context"
	"fmt"
	"strings"
	"time"
)

func (s *Scanner) analyzeBIMI(ctx context.Context, domain string) (*BIMIResult, error) {
	start := time.Now()
	selector := "default"
	result := &BIMIResult{
		Domain:   domain,
		Selector: selector,
		Metadata: CheckMetadata{
			CheckedAt: time.Now(),
		},
	}

	queryDomain := fmt.Sprintf("%s._bimi.%s", selector, domain)
	txtRecords, err := s.resolver.LookupTXT(ctx, queryDomain)
	if err != nil {
		result.Valid = false
		result.Findings = append(result.Findings, Finding{
			ID:          "bimi_no_record",
			Category:    CategoryBIMI,
			Severity:    SeverityInfo,
			Title:       "No BIMI record published",
			Description: "Brand Indicators for Message Identification (BIMI) record was not found.",
			Confidence:  0.85,
			Timestamp:   time.Now(),
		})
		result.Metadata.DurationMs = time.Since(start).Milliseconds()
		return result, nil
	}

	for _, txt := range txtRecords {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(txt)), "v=bimi1") {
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
	result.Version = "BIMI1"

	for _, part := range strings.Split(result.Record, ";") {
		part = strings.TrimSpace(part)
		if eqIdx := strings.Index(part, "="); eqIdx >= 0 {
			k := strings.TrimSpace(strings.ToLower(part[:eqIdx]))
			v := strings.TrimSpace(part[eqIdx+1:])
			if k == "l" {
				result.Location = v
			} else if k == "a" {
				result.Authority = v
			}
		}
	}

	result.Metadata.DurationMs = time.Since(start).Milliseconds()
	return result, nil
}
