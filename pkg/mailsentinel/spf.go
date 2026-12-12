package mailsentinel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

const (
	maxSPFLookups    = 10
	maxSPFVoidLookup = 2
	maxSPFDepth      = 10
)

func (s *Scanner) analyzeSPF(ctx context.Context, domain string) (*SPFResult, error) {
	start := time.Now()
	now := time.Now().UTC()
	result := &SPFResult{
		Domain:     domain,
		MaxLookups: maxSPFLookups,
		Metadata: CheckMetadata{
			CheckedAt: now,
		},
	}

	txtRecords, err := s.resolver.LookupTXT(ctx, domain)
	if err != nil && !errors.Is(err, ErrNoRecord) {
		result.Valid = false
		result.Findings = append(result.Findings, Finding{
			ID:          "spf_dns_error",
			Category:    CategorySPF,
			Severity:    SeverityHigh,
			Title:       "DNS lookup failed for SPF",
			Description: fmt.Sprintf("TXT query error: %s", err.Error()),
			Confidence:  0.4,
			Limitations: []string{"DNS lookup failed; SPF posture could not be verified."},
			Timestamp:   now,
		})
		result.Score = Score{
			Value:       100,
			Category:    ScoreAuthentication,
			Confidence:  0.2,
			Explanation: "SPF status unknown due to DNS error; score unpenalized.",
			Timestamp:   now,
		}
		result.Metadata.DurationMs = time.Since(start).Milliseconds()
		return result, nil
	}

	var spfRecords []string
	for _, txt := range txtRecords {
		trimmed := strings.TrimSpace(txt)
		lower := strings.ToLower(trimmed)
		if lower == "v=spf1" || strings.HasPrefix(lower, "v=spf1 ") {
			spfRecords = append(spfRecords, trimmed)
		}
	}

	if len(spfRecords) == 0 {
		result.Valid = false
		result.Findings = append(result.Findings, Finding{
			ID:             "spf_no_record",
			Category:       CategorySPF,
			Severity:       SeverityHigh,
			Title:          "No SPF record published",
			Description:    "Domain does not publish an SPF authorization record.",
			Confidence:     0.95,
			Recommendation: "Publish an SPF TXT record (v=spf1 ...) defining authorized senders.",
			Timestamp:      now,
		})
		result.Score = scoreSPF(result)
		result.Metadata.DurationMs = time.Since(start).Milliseconds()
		return result, nil
	}

	if len(spfRecords) > 1 {
		result.Findings = append(result.Findings, Finding{
			ID:             "spf_multiple_records",
			Category:       CategorySPF,
			Severity:       SeverityHigh,
			Title:          "Multiple SPF records found",
			Description:    fmt.Sprintf("Found %d records. RFC 7208 mandates exactly one SPF record per domain.", len(spfRecords)),
			Confidence:     1.0,
			Recommendation: "Merge all SPF rules into a single record.",
			Timestamp:      now,
		})
	}

	record := spfRecords[0]
	result.Record = record
	result.Version = "spf1"
	result.Valid = true

	mechanisms, redirect, explanation, parseFindings := parseSPFRecord(record)
	result.Mechanisms = mechanisms
	result.Redirect = redirect
	result.Explanation = explanation
	result.Findings = append(result.Findings, parseFindings...)

	for i := range mechanisms {
		if mechanisms[i].Type == SPFMechAll {
			result.AllMechanism = &mechanisms[i]
			break
		}
	}

	state := &spfEvalState{
		visited: map[string]bool{strings.ToLower(domain): true},
	}
	s.evaluateSPFChain(ctx, mechanisms, redirect, 1, result, state)

	result.DNSLookups = state.lookups
	if state.loopDetected {
		result.Findings = append(result.Findings, Finding{
			ID:             "spf_include_loop",
			Category:       CategorySPF,
			Severity:       SeverityCritical,
			Title:          "SPF include/redirect cycle detected",
			Description:    "A circular reference exists in the SPF include/redirect chain, causing PermError.",
			Confidence:     1.0,
			Recommendation: "Remove the circular include or redirect reference.",
			Timestamp:      now,
		})
	}

	if state.voidLookups > maxSPFVoidLookup {
		result.Findings = append(result.Findings, Finding{
			ID:             "spf_void_lookups",
			Category:       CategorySPF,
			Severity:       SeverityHigh,
			Title:          "SPF void lookup limit exceeded",
			Description:    fmt.Sprintf("Encountered %d void (NXDOMAIN/empty) DNS lookups; RFC 7208 §4.6.4 limits void lookups to %d.", state.voidLookups, maxSPFVoidLookup),
			Confidence:     0.9,
			Recommendation: "Remove dead or non-existent include/domain targets from the SPF record.",
			Timestamp:      now,
		})
	}

	if state.lookups > maxSPFLookups {
		result.Findings = append(result.Findings, Finding{
			ID:             "spf_lookup_limit_exceeded",
			Category:       CategorySPF,
			Severity:       SeverityCritical,
			Title:          "SPF DNS lookup limit exceeded",
			Description:    fmt.Sprintf("Recursive evaluation requires %d DNS lookups, exceeding the RFC 7208 limit of %d.", state.lookups, maxSPFLookups),
			Confidence:     0.95,
			Recommendation: "Reduce include mechanisms or flatten into ip4/ip6 subnets.",
			Timestamp:      now,
		})
	} else if state.lookups >= 8 {
		result.Findings = append(result.Findings, Finding{
			ID:             "spf_high_lookup_count",
			Category:       CategorySPF,
			Severity:       SeverityMedium,
			Title:          "SPF lookup count near RFC limit",
			Description:    fmt.Sprintf("SPF evaluation uses %d of the allowed %d DNS queries.", state.lookups, maxSPFLookups),
			Confidence:     0.9,
			Recommendation: "Monitor changes to prevent exceeding the 10-lookup limit.",
			Timestamp:      now,
		})
	}

	if result.AllMechanism != nil {
		switch result.AllMechanism.Qualifier {
		case SPFPass:
			result.Findings = append(result.Findings, Finding{
				ID:             "spf_pass_all",
				Category:       CategorySPF,
				Severity:       SeverityCritical,
				Title:          "SPF permits all senders (+all)",
				Description:    "+all authorizes any sender worldwide to send mail for this domain.",
				Confidence:     1.0,
				Recommendation: "Replace with -all or ~all immediately.",
				Timestamp:      now,
			})
		case SPFSoftFail:
			result.Findings = append(result.Findings, Finding{
				ID:             "spf_softfail_all",
				Category:       CategorySPF,
				Severity:       SeverityLow,
				Title:          "SPF configured with softfail (~all)",
				Description:    "Softfail (~all) marks unauthorized senders without requiring strict rejection.",
				Confidence:     1.0,
				Recommendation: "Upgrade to hard fail (-all) once mailstreams are validated.",
				Timestamp:      now,
			})
		case SPFNeutral:
			result.Findings = append(result.Findings, Finding{
				ID:             "spf_neutral_all",
				Category:       CategorySPF,
				Severity:       SeverityMedium,
				Title:          "SPF configured with neutral policy (?all)",
				Description:    "?all provides no sender protection.",
				Confidence:     1.0,
				Recommendation: "Upgrade to ~all or -all.",
				Timestamp:      now,
			})
		case SPFFail:
			result.Findings = append(result.Findings, Finding{
				ID:          "spf_hardfail_all",
				Category:    CategorySPF,
				Severity:    SeverityInfo,
				Title:       "SPF enforces hard fail (-all)",
				Description: "Unauthorized sending IP addresses are explicitly instructed to be rejected.",
				Confidence:  1.0,
				Timestamp:   now,
			})
		}
	} else if redirect == "" {
		result.Findings = append(result.Findings, Finding{
			ID:             "spf_missing_all",
			Category:       CategorySPF,
			Severity:       SeverityMedium,
			Title:          "SPF lacks an 'all' mechanism",
			Description:    "Record does not end with an 'all' fallback policy or redirect modifier.",
			Confidence:     0.95,
			Recommendation: "Append -all to the SPF record.",
			Timestamp:      now,
		})
	}

	for _, m := range mechanisms {
		if m.Type == SPFMechPTR {
			result.Findings = append(result.Findings, Finding{
				ID:             "spf_ptr_deprecated",
				Category:       CategorySPF,
				Severity:       SeverityMedium,
				Title:          "Deprecated 'ptr' mechanism found",
				Description:    "The ptr mechanism is deprecated in RFC 7208 §5.5.",
				Confidence:     1.0,
				Recommendation: "Replace 'ptr' with explicit ip4 or ip6 mechanisms.",
				Timestamp:      now,
			})
			break
		}
	}

	result.Score = scoreSPF(result)
	result.Metadata.DurationMs = time.Since(start).Milliseconds()
	return result, nil
}

type spfEvalState struct {
	visited      map[string]bool
	lookups      int
	voidLookups  int
	loopDetected bool
}

func (s *Scanner) evaluateSPFChain(ctx context.Context, mechanisms []SPFMechanism, redirect string, depth int, result *SPFResult, state *spfEvalState) {
	if depth > maxSPFDepth {
		return
	}

	for _, m := range mechanisms {
		switch m.Type {
		case SPFMechA, SPFMechMX, SPFMechPTR, SPFMechExists:
			state.lookups++
		case SPFMechInclude:
			state.lookups++
			if m.Value == "" {
				continue
			}
			target := strings.ToLower(m.Value)
			if state.visited[target] {
				state.loopDetected = true
				result.Includes = append(result.Includes, SPFInclude{
					Domain: m.Value,
					Depth:  depth,
					Error:  "circular include detected",
				})
				continue
			}
			state.visited[target] = true
			s.resolveSPFInclude(ctx, m.Value, depth, result, state)
		}
	}

	if redirect != "" {
		state.lookups++
		target := strings.ToLower(redirect)
		if state.visited[target] {
			state.loopDetected = true
			result.Includes = append(result.Includes, SPFInclude{
				Domain: redirect,
				Depth:  depth,
				Error:  "circular redirect detected",
			})
			return
		}
		state.visited[target] = true
		s.resolveSPFInclude(ctx, redirect, depth, result, state)
	}
}

func (s *Scanner) resolveSPFInclude(ctx context.Context, targetDomain string, depth int, result *SPFResult, state *spfEvalState) {
	inc := SPFInclude{
		Domain: targetDomain,
		Depth:  depth,
	}

	// Skip DNS lookup if target uses SPF macros (e.g. %{i})
	if strings.Contains(targetDomain, "%{") {
		inc.Error = "contains dynamic SPF macro; cannot resolve statically"
		result.Includes = append(result.Includes, inc)
		return
	}

	beforeLookups := state.lookups
	txtRecords, err := s.resolver.LookupTXT(ctx, targetDomain)
	if err != nil {
		if errors.Is(err, ErrNoRecord) {
			state.voidLookups++
		}
		inc.Error = err.Error()
		result.Includes = append(result.Includes, inc)
		return
	}

	var spfRec string
	for _, txt := range txtRecords {
		trimmed := strings.TrimSpace(txt)
		lower := strings.ToLower(trimmed)
		if lower == "v=spf1" || strings.HasPrefix(lower, "v=spf1 ") {
			spfRec = trimmed
			break
		}
	}

	if spfRec == "" {
		state.voidLookups++
		inc.Error = "no SPF record found"
		result.Includes = append(result.Includes, inc)
		return
	}

	inc.Record = spfRec
	mechs, redir, _, _ := parseSPFRecord(spfRec)

	idx := len(result.Includes)
	result.Includes = append(result.Includes, inc)

	s.evaluateSPFChain(ctx, mechs, redir, depth+1, result, state)
	result.Includes[idx].Lookups = state.lookups - beforeLookups
}

func parseSPFRecord(record string) (mechanisms []SPFMechanism, redirect, explanation string, findings []Finding) {
	parts := strings.Fields(record)
	if len(parts) == 0 {
		return nil, "", "", nil
	}

	start := 0
	if strings.EqualFold(parts[0], "v=spf1") {
		start = 1
	}

	now := time.Now().UTC()
	for _, part := range parts[start:] {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		lowerPart := strings.ToLower(part)
		if strings.HasPrefix(lowerPart, "redirect=") {
			redirect = part[len("redirect="):]
			continue
		}
		if strings.HasPrefix(lowerPart, "exp=") {
			explanation = part[len("exp="):]
			continue
		}

		mech := parseSPFMech(part)
		if mech != nil {
			mechanisms = append(mechanisms, *mech)
		} else {
			findings = append(findings, Finding{
				ID:          "spf_unknown_term",
				Category:    CategorySPF,
				Severity:    SeverityLow,
				Title:       "Unrecognized SPF mechanism",
				Description: fmt.Sprintf("Directive '%s' is not valid RFC 7208 syntax.", part),
				Confidence:  0.85,
				Timestamp:   now,
			})
		}
	}

	return mechanisms, redirect, explanation, findings
}

func parseSPFMech(s string) *SPFMechanism {
	if s == "" {
		return nil
	}
	mech := &SPFMechanism{
		Qualifier: SPFPass,
	}

	switch s[0] {
	case '+':
		mech.Qualifier = SPFPass
		s = s[1:]
	case '-':
		mech.Qualifier = SPFFail
		s = s[1:]
	case '~':
		mech.Qualifier = SPFSoftFail
		s = s[1:]
	case '?':
		mech.Qualifier = SPFNeutral
		s = s[1:]
	}

	colonIdx := strings.Index(s, ":")
	var mechType, rest string
	if colonIdx >= 0 {
		mechType = strings.ToLower(s[:colonIdx])
		rest = s[colonIdx+1:]
	} else if slashIdx := strings.Index(s, "/"); slashIdx >= 0 {
		mechType = strings.ToLower(s[:slashIdx])
		rest = s[slashIdx:]
	} else {
		mechType = strings.ToLower(s)
	}

	var value string
	if strings.HasPrefix(rest, "/") {
		if _, err := fmt.Sscanf(rest[1:], "%d", &mech.PrefixLen); err != nil {
			return nil
		}
	} else if slashIdx := strings.LastIndex(rest, "/"); slashIdx >= 0 {
		value = rest[:slashIdx]
		if _, err := fmt.Sscanf(rest[slashIdx+1:], "%d", &mech.PrefixLen); err != nil {
			return nil
		}
	} else {
		value = rest
	}

	switch mechType {
	case "all":
		if value != "" || mech.PrefixLen != 0 {
			return nil
		}
		mech.Type = SPFMechAll
	case "include":
		if value == "" {
			return nil
		}
		mech.Type = SPFMechInclude
	case "a":
		mech.Type = SPFMechA
	case "mx":
		mech.Type = SPFMechMX
	case "ptr":
		mech.Type = SPFMechPTR
	case "ip4":
		if value == "" {
			return nil
		}
		ip := net.ParseIP(value)
		if ip == nil || ip.To4() == nil {
			return nil
		}
		if mech.PrefixLen < 0 || mech.PrefixLen > 32 {
			return nil
		}
		mech.Type = SPFMechIP4
	case "ip6":
		if value == "" {
			return nil
		}
		ip := net.ParseIP(value)
		if ip == nil || ip.To4() != nil {
			return nil
		}
		if mech.PrefixLen < 0 || mech.PrefixLen > 128 {
			return nil
		}
		mech.Type = SPFMechIP6
	case "exists":
		if value == "" {
			return nil
		}
		mech.Type = SPFMechExists
	default:
		return nil
	}

	mech.Value = value
	return mech
}

func scoreSPF(result *SPFResult) Score {
	now := time.Now().UTC()
	score := 100.0
	if result.Record == "" {
		return Score{
			Value:       0,
			Category:    ScoreAuthentication,
			Confidence:  0.9,
			Explanation: "No SPF record found.",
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
		Explanation: fmt.Sprintf("SPF posture score: %.0f/100.", score),
		Timestamp:   now,
	}
}
