package mailsentinel

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

func (s *Scanner) analyzeDMARC(ctx context.Context, domain string) (*DMARCResult, error) {
	start := time.Now()
	now := time.Now().UTC()
	result := &DMARCResult{
		Domain:         domain,
		Percentage:     100,
		DKIMAlignment:  DMARCAlignmentRelaxed,
		SPFAlignment:   DMARCAlignmentRelaxed,
		ReportInterval: 86400,
		Metadata: CheckMetadata{
			CheckedAt: now,
		},
	}

	queryDomain := "_dmarc." + domain
	txtRecords, err := s.resolver.LookupTXT(ctx, queryDomain)
	if err != nil && !errors.Is(err, ErrNoRecord) {
		result.Valid = false
		result.Findings = append(result.Findings, Finding{
			ID:          "dmarc_lookup_error",
			Category:    CategoryDMARC,
			Severity:    SeverityHigh,
			Title:       "DMARC DNS lookup failed",
			Description: fmt.Sprintf("Query at %s failed: %s", queryDomain, err.Error()),
			Confidence:  0.4,
			Limitations: []string{"DNS lookup failed; DMARC posture could not be confirmed."},
			Timestamp:   now,
		})
		result.Score = Score{
			Value:       100,
			Category:    ScoreAuthentication,
			Confidence:  0.2,
			Explanation: "DMARC status unknown due to DNS error; score unpenalized.",
			Timestamp:   now,
		}
		result.Metadata.DurationMs = time.Since(start).Milliseconds()
		return result, nil
	}

	var dmarcRecords []string
	for _, txt := range txtRecords {
		trimmed := strings.TrimSpace(txt)
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "v=dmarc1") {
			dmarcRecords = append(dmarcRecords, trimmed)
		}
	}

	if len(dmarcRecords) == 0 {
		result.Valid = false
		result.Findings = append(result.Findings, Finding{
			ID:             "dmarc_no_record",
			Category:       CategoryDMARC,
			Severity:       SeverityHigh,
			Title:          "No DMARC record published",
			Description:    "Domain lacks an active DMARC policy record (v=DMARC1).",
			Confidence:     0.95,
			Recommendation: "Implement DMARC with p=none initially to capture aggregate telemetry.",
			Timestamp:      now,
		})
		result.Score = scoreDMARC(result)
		result.Metadata.DurationMs = time.Since(start).Milliseconds()
		return result, nil
	}

	if len(dmarcRecords) > 1 {
		result.Findings = append(result.Findings, Finding{
			ID:             "dmarc_multiple_records",
			Category:       CategoryDMARC,
			Severity:       SeverityHigh,
			Title:          "Multiple DMARC records discovered",
			Description:    fmt.Sprintf("Found %d records. RFC 7489 forbids publishing more than one DMARC record.", len(dmarcRecords)),
			Confidence:     1.0,
			Recommendation: "Consolidate into a single DMARC record.",
			Timestamp:      now,
		})
	}

	record := dmarcRecords[0]
	result.Record = record
	result.Valid = true
	result.Version = "DMARC1"

	tags := parseDMARCTags(record)

	if p, ok := tags["p"]; ok {
		switch strings.ToLower(p) {
		case "none":
			result.Policy = DMARCPolicyNone
			result.Findings = append(result.Findings, Finding{
				ID:             "dmarc_policy_none",
				Category:       CategoryDMARC,
				Severity:       SeverityMedium,
				Title:          "DMARC policy in monitoring mode (p=none)",
				Description:    "p=none collects telemetry but does not instruct receivers to block spoofed emails.",
				Confidence:     1.0,
				Recommendation: "Upgrade to p=quarantine or p=reject once legitimate sending sources pass authentication.",
				Timestamp:      now,
			})
		case "quarantine":
			result.Policy = DMARCPolicyQuarantine
			result.Findings = append(result.Findings, Finding{
				ID:             "dmarc_policy_quarantine",
				Category:       CategoryDMARC,
				Severity:       SeverityInfo,
				Title:          "DMARC policy set to quarantine",
				Description:    "Failing messages are treated as suspicious and delivered to spam/quarantine.",
				Confidence:     1.0,
				Recommendation: "Advance to p=reject for complete spoofing mitigation.",
				Timestamp:      now,
			})
		case "reject":
			result.Policy = DMARCPolicyReject
			result.Findings = append(result.Findings, Finding{
				ID:          "dmarc_policy_reject",
				Category:    CategoryDMARC,
				Severity:    SeverityInfo,
				Title:       "DMARC policy enforces rejection (p=reject)",
				Description: "Failing messages are dropped by compliant receivers. Maximum protection against impersonation.",
				Confidence:  1.0,
				Timestamp:   now,
			})
		default:
			result.Valid = false
			result.Findings = append(result.Findings, Finding{
				ID:          "dmarc_invalid_policy",
				Category:    CategoryDMARC,
				Severity:    SeverityHigh,
				Title:       "Invalid DMARC policy tag",
				Description: fmt.Sprintf("Unrecognized policy '%s'. Must be none, quarantine, or reject.", p),
				Confidence:  1.0,
				Timestamp:   now,
			})
		}
	} else {
		result.Valid = false
		result.Findings = append(result.Findings, Finding{
			ID:          "dmarc_missing_policy",
			Category:    CategoryDMARC,
			Severity:    SeverityHigh,
			Title:       "Missing required p= tag in DMARC",
			Description: "The p= policy tag is required by RFC 7489.",
			Confidence:  1.0,
			Timestamp:   now,
		})
	}

	if sp, ok := tags["sp"]; ok {
		switch strings.ToLower(sp) {
		case "none":
			result.SubdomainPolicy = DMARCPolicyNone
		case "quarantine":
			result.SubdomainPolicy = DMARCPolicyQuarantine
		case "reject":
			result.SubdomainPolicy = DMARCPolicyReject
		default:
			result.Findings = append(result.Findings, Finding{
				ID:          "dmarc_invalid_subdomain_policy",
				Category:    CategoryDMARC,
				Severity:    SeverityMedium,
				Title:       "Invalid DMARC subdomain policy tag",
				Description: fmt.Sprintf("Unrecognized sp= value '%s'.", sp),
				Confidence:  1.0,
				Timestamp:   now,
			})
		}
	} else {
		result.SubdomainPolicy = result.Policy
	}

	if pct, ok := tags["pct"]; ok {
		val, err := strconv.Atoi(pct)
		if err != nil || val < 0 || val > 100 {
			result.Findings = append(result.Findings, Finding{
				ID:          "dmarc_invalid_percentage",
				Category:    CategoryDMARC,
				Severity:    SeverityMedium,
				Title:       "Invalid DMARC percentage value",
				Description: fmt.Sprintf("pct=%s must be an integer between 0 and 100.", pct),
				Confidence:  1.0,
				Timestamp:   now,
			})
		} else {
			result.Percentage = val
			if val < 100 {
				result.Findings = append(result.Findings, Finding{
					ID:             "dmarc_partial_percentage",
					Category:       CategoryDMARC,
					Severity:       SeverityMedium,
					Title:          "Partial DMARC enforcement percentage",
					Description:    fmt.Sprintf("pct=%d applies the policy to only %d%% of failing messages.", val, val),
					Confidence:     1.0,
					Recommendation: "Increase pct to 100% when ready.",
					Timestamp:      now,
				})
			}
		}
	}

	if adkim, ok := tags["adkim"]; ok {
		switch strings.ToLower(adkim) {
		case "s":
			result.DKIMAlignment = DMARCAlignmentStrict
		case "r":
			result.DKIMAlignment = DMARCAlignmentRelaxed
		default:
			result.Findings = append(result.Findings, Finding{
				ID:          "dmarc_invalid_adkim",
				Category:    CategoryDMARC,
				Severity:    SeverityLow,
				Title:       "Invalid adkim alignment mode",
				Description: fmt.Sprintf("Expected 'r' or 's', got '%s'.", adkim),
				Confidence:  1.0,
				Timestamp:   now,
			})
		}
	}

	if aspf, ok := tags["aspf"]; ok {
		switch strings.ToLower(aspf) {
		case "s":
			result.SPFAlignment = DMARCAlignmentStrict
		case "r":
			result.SPFAlignment = DMARCAlignmentRelaxed
		default:
			result.Findings = append(result.Findings, Finding{
				ID:          "dmarc_invalid_aspf",
				Category:    CategoryDMARC,
				Severity:    SeverityLow,
				Title:       "Invalid aspf alignment mode",
				Description: fmt.Sprintf("Expected 'r' or 's', got '%s'.", aspf),
				Confidence:  1.0,
				Timestamp:   now,
			})
		}
	}

	if rua, ok := tags["rua"]; ok {
		for _, uri := range strings.Split(rua, ",") {
			trimmed := strings.TrimSpace(uri)
			if trimmed == "" {
				continue
			}
			result.AggregateURIs = append(result.AggregateURIs, trimmed)
			if !strings.HasPrefix(strings.ToLower(trimmed), "mailto:") {
				result.Findings = append(result.Findings, Finding{
					ID:             "dmarc_invalid_rua_scheme",
					Category:       CategoryDMARC,
					Severity:       SeverityMedium,
					Title:          "Invalid DMARC rua URI scheme",
					Description:    fmt.Sprintf("Reporting URI '%s' must use the mailto: scheme per RFC 7489.", trimmed),
					Confidence:     1.0,
					Recommendation: "Prefix aggregate reporting address with mailto:.",
					Timestamp:      now,
				})
			}
		}
	} else {
		result.Findings = append(result.Findings, Finding{
			ID:             "dmarc_no_aggregate_reporting",
			Category:       CategoryDMARC,
			Severity:       SeverityMedium,
			Title:          "No aggregate reporting URI (rua=) configured",
			Description:    "Aggregate reports provide visibility into sender IP infrastructure.",
			Confidence:     1.0,
			Recommendation: "Specify rua=mailto:... to receive aggregate reports.",
			Timestamp:      now,
		})
	}

	if ruf, ok := tags["ruf"]; ok {
		for _, uri := range strings.Split(ruf, ",") {
			trimmed := strings.TrimSpace(uri)
			if trimmed != "" {
				result.ForensicURIs = append(result.ForensicURIs, trimmed)
			}
		}
		result.Findings = append(result.Findings, Finding{
			ID:          "dmarc_forensic_reporting",
			Category:    CategoryDMARC,
			Severity:    SeverityLow,
			Title:       "Forensic reporting enabled (ruf=)",
			Description: "Failure reports may include message headers or excerpts; ensure reporting inbox is secured.",
			Confidence:  0.9,
			Limitations: []string{"Many major mailbox providers suppress forensic reports for privacy reasons."},
			Timestamp:   now,
		})
	}

	if fo, ok := tags["fo"]; ok {
		result.FailureOptions = fo
	}

	if ri, ok := tags["ri"]; ok {
		if val, err := strconv.Atoi(ri); err == nil && val > 0 {
			result.ReportInterval = val
		}
	}

	result.Score = scoreDMARC(result)
	result.Metadata.DurationMs = time.Since(start).Milliseconds()
	return result, nil
}

func parseDMARCTags(record string) map[string]string {
	tags := make(map[string]string)
	for _, part := range strings.Split(record, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if eqIdx := strings.Index(part, "="); eqIdx >= 0 {
			key := strings.TrimSpace(part[:eqIdx])
			value := strings.TrimSpace(part[eqIdx+1:])
			tags[strings.ToLower(key)] = value
		}
	}
	return tags
}

func scoreDMARC(result *DMARCResult) Score {
	now := time.Now().UTC()
	score := 100.0
	if result.Record == "" || !result.Valid {
		return Score{
			Value:       0,
			Category:    ScoreAuthentication,
			Confidence:  0.9,
			Explanation: "No valid DMARC record found.",
			Timestamp:   now,
		}
	}

	for _, f := range result.Findings {
		score -= f.Severity.Weight()
	}
	if score < 0 {
		score = 0
	}

	return Score{
		Value:       score,
		Category:    ScoreAuthentication,
		Confidence:  0.9,
		Explanation: fmt.Sprintf("DMARC score: %.0f/100 (policy: %s).", score, result.Policy),
		Timestamp:   now,
	}
}
