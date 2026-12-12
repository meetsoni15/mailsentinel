package mailsentinel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
	"golang.org/x/text/unicode/norm"
)

func (s *Scanner) checkEmailAddress(ctx context.Context, rawEmail string) (*EmailCheckResult, error) {
	start := time.Now()
	now := time.Now().UTC()
	email := norm.NFC.String(strings.TrimSpace(rawEmail))

	result := &EmailCheckResult{
		Email: email,
		Metadata: CheckMetadata{
			CheckedAt: now,
		},
	}

	localPart, domain, err := ParseEmail(email)
	if err != nil {
		result.Valid = false
		result.SyntaxValid = false
		result.Findings = append(result.Findings, Finding{
			ID:          "email_invalid_syntax",
			Category:    CategorySyntax,
			Severity:    SeverityHigh,
			Title:       "Invalid email syntax",
			Description: fmt.Sprintf("Email address failed syntax validation: %s", err.Error()),
			Confidence:  1.0,
			Timestamp:   now,
		})
		result.Score = Score{
			Value:       0,
			Category:    ScoreEmailQuality,
			Confidence:  1.0,
			Explanation: "Email address failed RFC 5321/5322 syntax validation.",
			Timestamp:   now,
		}
		result.Metadata.DurationMs = time.Since(start).Milliseconds()
		return result, nil
	}

	result.SyntaxValid = true
	result.LocalPart = localPart
	result.Domain = domain

	asciiDomain, idnaErr := idna.Lookup.ToASCII(domain)
	if idnaErr == nil && asciiDomain != domain {
		result.IsIDN = true
		result.ASCIIDomain = asciiDomain
		result.NormalizedEmail = localPart + "@" + asciiDomain
	} else {
		result.NormalizedEmail = localPart + "@" + domain
	}

	lookupDomain := domain
	if result.ASCIIDomain != "" {
		lookupDomain = result.ASCIIDomain
	}

	if idx := strings.Index(localPart, "+"); idx >= 0 {
		result.HasPlusAddress = true
		result.PlusTag = localPart[idx+1:]
		result.Findings = append(result.Findings, Finding{
			ID:          "email_plus_addressing",
			Category:    CategoryEmail,
			Severity:    SeverityInfo,
			Title:       "Plus-addressing detected",
			Description: fmt.Sprintf("Email uses plus-addressing with tag '%s'.", result.PlusTag),
			Confidence:  1.0,
			Timestamp:   now,
		})
	}

	base := strings.ToLower(localPart)
	if idx := strings.Index(base, "+"); idx >= 0 {
		base = base[:idx]
	}
	if defaultRolePrefixes[base] {
		result.IsRoleBased = true
		result.Findings = append(result.Findings, Finding{
			ID:          "email_role_based",
			Category:    CategoryEmail,
			Severity:    SeverityLow,
			Title:       "Role-based mailbox prefix",
			Description: fmt.Sprintf("'%s' is commonly configured as a generic role or functional mailbox.", base),
			Confidence:  0.95,
			Timestamp:   now,
		})
	}

	if s.isDisposable(ctx, domain) || (result.ASCIIDomain != "" && s.isDisposable(ctx, result.ASCIIDomain)) {
		result.IsDisposable = true
		result.Findings = append(result.Findings, Finding{
			ID:          "email_disposable_domain",
			Category:    CategoryEmail,
			Severity:    SeverityHigh,
			Title:       "Disposable email provider identified",
			Description: "Domain matches known disposable or temporary email services.",
			Evidence: []Evidence{{
				Source:    "disposable_dataset",
				Key:       "domain",
				Value:     domain,
				Timestamp: now,
			}},
			Confidence: 0.95,
			Limitations: []string{
				"Based on curated domain lists; freshly created disposable domains might not match immediately.",
			},
			Timestamp: now,
		})
	}

	if defaultFreeProviders[strings.ToLower(domain)] {
		result.IsFreeProvider = true
		result.Findings = append(result.Findings, Finding{
			ID:          "email_free_provider",
			Category:    CategoryEmail,
			Severity:    SeverityInfo,
			Title:       "Consumer webmail provider",
			Description: "Domain is a public free consumer email service.",
			Confidence:  0.95,
			Timestamp:   now,
		})
	}

	// DNS existence and MX/fallback lookup
	dnsUnavailable := false
	mxRecords, mxErr := s.resolver.LookupMX(ctx, lookupDomain)
	if mxErr == nil && len(mxRecords) > 0 {
		result.DomainExists = true
		result.HasMX = true
		for _, mx := range mxRecords {
			result.MXRecords = append(result.MXRecords, MXRecord{
				Host:     mx.Host,
				Priority: mx.Pref,
			})
		}
	} else {
		aRecords, aErr := s.resolver.LookupA(ctx, lookupDomain)
		aaaaRecords, aaaaErr := s.resolver.LookupAAAA(ctx, lookupDomain)
		if len(aRecords) > 0 || len(aaaaRecords) > 0 {
			result.DomainExists = true
			result.HasAFallback = true
		} else if isDNSTransportError(mxErr) && isDNSTransportError(aErr) && isDNSTransportError(aaaaErr) {
			dnsUnavailable = true
			result.Findings = append(result.Findings, Finding{
				ID:          "email_dns_unavailable",
				Category:    CategoryDNS,
				Severity:    SeverityInfo,
				Title:       "DNS lookup unavailable",
				Description: fmt.Sprintf("Could not verify domain DNS records: %v", mxErr),
				Confidence:  0.2,
				Limitations: []string{"DNS resolver unreachable or timed out; domain existence could not be confirmed."},
				Timestamp:   now,
			})
		}
	}

	if !result.DomainExists && !dnsUnavailable {
		result.Valid = false
		result.Findings = append(result.Findings, Finding{
			ID:          "email_domain_no_dns",
			Category:    CategoryDNS,
			Severity:    SeverityHigh,
			Title:       "Domain DNS records not found",
			Description: "No MX, A, or AAAA records exist for this domain.",
			Confidence:  0.9,
			Timestamp:   now,
		})
	}

	flags := detectSuspiciousPatterns(localPart)
	if len(flags) > 0 {
		result.Suspicious = true
		result.SuspiciousFlags = flags
		result.Findings = append(result.Findings, Finding{
			ID:          "email_suspicious_patterns",
			Category:    CategoryEmail,
			Severity:    SeverityMedium,
			Title:       "Suspicious character patterns observed",
			Description: fmt.Sprintf("Pattern heuristics flagged: %s", strings.Join(flags, ", ")),
			Confidence:  0.7,
			Limitations: []string{"Heuristic observation only; not definitive proof of malicious activity."},
			Timestamp:   now,
		})
	}

	homoglyphs := detectDomainHomoglyphs(domain)
	if len(homoglyphs) > 0 {
		result.Homoglyphs = homoglyphs
		result.Suspicious = true
		result.Findings = append(result.Findings, Finding{
			ID:          "email_homoglyph_domain",
			Category:    CategoryEmail,
			Severity:    SeverityHigh,
			Title:       "Lookalike homoglyphs detected in domain",
			Description: "Domain contains characters from non-Latin scripts visually mimicking Latin characters.",
			Confidence:  0.85,
			Timestamp:   now,
		})
	}

	similar := detectSimilarDomains(lookupDomain)
	if len(similar) > 0 {
		result.SimilarDomains = similar
		result.Findings = append(result.Findings, Finding{
			ID:          "email_similar_domain",
			Category:    CategoryEmail,
			Severity:    SeverityMedium,
			Title:       "Domain closely resembles a well-known domain",
			Description: fmt.Sprintf("Domain '%s' is typographically similar to '%s' (similarity %.0f%%).", domain, similar[0].Domain, similar[0].Similarity*100),
			Evidence: []Evidence{{
				Source:    "typo_similarity",
				Key:       "target_domain",
				Value:     similar[0].Domain,
				Timestamp: now,
			}},
			Confidence:  0.8,
			Limitations: []string{"Similarity check flags potential typos or impersonation; verify user intent."},
			Timestamp:   now,
		})
	}

	if result.SyntaxValid && result.DomainExists {
		result.Valid = true
	}

	result.Score = computeEmailScore(result, dnsUnavailable)
	result.Metadata.DurationMs = time.Since(start).Milliseconds()
	result.Metadata.Limitations = []string{
		"Syntax and DNS checks verify structural and routing validity only. They do not confirm that the mailbox exists or will accept inbound messages.",
	}

	return result, nil
}

func isDNSTransportError(err error) bool {
	if err == nil {
		return false
	}
	return !errors.Is(err, ErrNoRecord)
}

// ParseEmail parses an email address into local part and domain according to
// RFC 5321/5322 bounds and character rules.
func ParseEmail(email string) (localPart, domain string, err error) {
	if email == "" {
		return "", "", fmt.Errorf("email address is empty")
	}
	if len(email) > 254 {
		return "", "", fmt.Errorf("email address exceeds 254 characters")
	}

	atIdx := strings.LastIndex(email, "@")
	if atIdx < 0 {
		return "", "", fmt.Errorf("missing @ symbol")
	}
	if atIdx == 0 {
		return "", "", fmt.Errorf("local part is empty")
	}
	if atIdx == len(email)-1 {
		return "", "", fmt.Errorf("domain part is empty")
	}

	localPart = email[:atIdx]
	domain = email[atIdx+1:]

	if len(localPart) > 64 {
		return "", "", fmt.Errorf("local part exceeds 64 characters")
	}

	if err := validateLocalPart(localPart); err != nil {
		return "", "", fmt.Errorf("invalid local part: %w", err)
	}

	if err := validateDomain(domain); err != nil {
		return "", "", fmt.Errorf("invalid domain: %w", err)
	}

	return localPart, strings.ToLower(domain), nil
}

func validateLocalPart(local string) error {
	if local == "" {
		return fmt.Errorf("empty local part")
	}
	if strings.HasPrefix(local, `"`) && strings.HasSuffix(local, `"`) {
		if len(local) < 2 {
			return fmt.Errorf("malformed quoted local part")
		}
		return nil
	}
	if strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") {
		return fmt.Errorf("local part cannot start or end with a dot")
	}
	if strings.Contains(local, "..") {
		return fmt.Errorf("local part cannot contain consecutive dots")
	}

	for _, r := range local {
		if r > 127 {
			if !unicode.IsLetter(r) && !unicode.IsNumber(r) {
				return fmt.Errorf("invalid character in local part: %c", r)
			}
			continue
		}
		if !isValidLocalChar(byte(r)) {
			return fmt.Errorf("invalid character in local part: %c", r)
		}
	}
	return nil
}

func isValidLocalChar(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '.', '!', '#', '$', '%', '&', '\'', '*', '+', '-', '/', '=', '?', '^', '_', '`', '{', '|', '}', '~':
		return true
	}
	return false
}

func validateDomain(domain string) error {
	if domain == "" {
		return fmt.Errorf("empty domain")
	}

	if strings.HasPrefix(domain, "[") && strings.HasSuffix(domain, "]") {
		ip := domain[1 : len(domain)-1]
		if strings.HasPrefix(ip, "IPv6:") {
			ip = ip[5:]
		}
		if net.ParseIP(ip) == nil {
			return fmt.Errorf("invalid IP literal")
		}
		return nil
	}

	if len(domain) > 253 {
		return fmt.Errorf("domain exceeds 253 characters")
	}

	asciiDomain, err := idna.Lookup.ToASCII(domain)
	if err != nil {
		return fmt.Errorf("IDNA conversion failed: %w", err)
	}

	labels := strings.Split(asciiDomain, ".")
	if len(labels) < 2 {
		return fmt.Errorf("domain must have at least two labels")
	}

	for _, label := range labels {
		if label == "" {
			return fmt.Errorf("domain contains empty label")
		}
		if len(label) > 63 {
			return fmt.Errorf("domain label exceeds 63 characters")
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("domain label cannot start or end with a hyphen")
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
				return fmt.Errorf("invalid domain label character: %c", r)
			}
		}
	}

	tld := labels[len(labels)-1]
	allDigits := true
	for _, r := range tld {
		if !unicode.IsDigit(r) {
			allDigits = false
			break
		}
	}
	if allDigits {
		return fmt.Errorf("TLD cannot be all numeric")
	}

	return nil
}

func isDisposableDomain(domain string) bool {
	d := strings.ToLower(strings.TrimSpace(domain))
	if defaultDisposableDomains[d] {
		return true
	}
	parts := strings.Split(d, ".")
	for i := 1; i < len(parts)-1; i++ {
		parent := strings.Join(parts[i:], ".")
		if defaultDisposableDomains[parent] {
			return true
		}
	}
	return false
}

func detectSuspiciousPatterns(localPart string) []string {
	var flags []string
	lower := strings.ToLower(localPart)

	for _, kb := range []string{"qwerty", "asdfgh", "zxcvbn", "qwertz", "azerty"} {
		if strings.Contains(lower, kb) {
			flags = append(flags, "keyboard_sequence")
			break
		}
	}

	numCount := 0
	for _, r := range localPart {
		if unicode.IsDigit(r) {
			numCount++
		}
	}
	totalLen := utf8.RuneCountInString(localPart)
	if totalLen > 4 && float64(numCount)/float64(totalLen) > 0.6 {
		flags = append(flags, "high_numeric_ratio")
	}

	if totalLen > 40 {
		flags = append(flags, "unusual_length")
	}

	if hasSequentialChars(lower, 5) {
		flags = append(flags, "sequential_characters")
	}

	if hasRepeatedChars(lower, 4) {
		flags = append(flags, "repeated_characters")
	}

	return flags
}

func hasSequentialChars(s string, n int) bool {
	if len(s) < n {
		return false
	}
	runes := []rune(s)
	count := 1
	for i := 1; i < len(runes); i++ {
		if runes[i] == runes[i-1]+1 {
			count++
			if count >= n {
				return true
			}
		} else {
			count = 1
		}
	}
	return false
}

func hasRepeatedChars(s string, n int) bool {
	if len(s) < n {
		return false
	}
	runes := []rune(s)
	count := 1
	for i := 1; i < len(runes); i++ {
		if runes[i] == runes[i-1] {
			count++
			if count >= n {
				return true
			}
		} else {
			count = 1
		}
	}
	return false
}

func detectDomainHomoglyphs(domain string) []HomoglyphMatch {
	if !utf8.ValidString(domain) {
		return nil
	}
	isASCII := true
	for _, r := range domain {
		if r > 127 {
			isASCII = false
			break
		}
	}
	if isASCII {
		return nil
	}

	var matches []HomoglyphMatch
	seen := make(map[rune]bool)

	for _, r := range domain {
		if r <= 127 || r == '.' || r == '-' || seen[r] {
			continue
		}
		seen[r] = true

		if info, ok := defaultHomoglyphs[r]; ok {
			matches = append(matches, HomoglyphMatch{
				Original:    string(r),
				Lookalike:   string(info.latin),
				Script:      info.script,
				Description: fmt.Sprintf("%s character visually mimicking Latin '%c'", info.script, info.latin),
			})
		}
	}

	return matches
}

func detectSimilarDomains(domain string) []SimilarDomain {
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	if d == "" {
		return nil
	}
	for _, ref := range referenceDomains {
		if d == ref {
			return nil
		}
	}

	var matches []SimilarDomain
	for _, ref := range referenceDomains {
		dist := damerauLevenshtein(d, ref)
		maxLen := len(d)
		if len(ref) > maxLen {
			maxLen = len(ref)
		}
		if maxLen == 0 {
			continue
		}
		sim := 1.0 - float64(dist)/float64(maxLen)
		if dist > 0 && dist <= 2 && sim >= 0.70 {
			matches = append(matches, SimilarDomain{
				Domain:     ref,
				Similarity: sim,
				Type:       "typo",
			})
		}
	}
	return matches
}

func damerauLevenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	la, lb := len(ra), len(rb)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}

	d := make([][]int, la+1)
	for i := range d {
		d[i] = make([]int, lb+1)
		d[i][0] = i
	}
	for j := 0; j <= lb; j++ {
		d[0][j] = j
	}

	for i := 1; i <= la; i++ {
		for j := 1; j <= lb; j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			del := d[i-1][j] + 1
			ins := d[i][j-1] + 1
			sub := d[i-1][j-1] + cost
			minVal := del
			if ins < minVal {
				minVal = ins
			}
			if sub < minVal {
				minVal = sub
			}
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				trans := d[i-2][j-2] + cost
				if trans < minVal {
					minVal = trans
				}
			}
			d[i][j] = minVal
		}
	}
	return d[la][lb]
}

func computeEmailScore(result *EmailCheckResult, dnsUnavailable bool) Score {
	score := 100.0
	confidence := 0.6
	now := time.Now().UTC()
	var components []ScoreComponent

	if !result.SyntaxValid {
		return Score{
			Value:       0,
			Category:    ScoreEmailQuality,
			Confidence:  1.0,
			Explanation: "Email syntax violates RFC 5321/5322.",
			Timestamp:   now,
		}
	}

	components = append(components, ScoreComponent{
		Name:        "syntax_conformance",
		Score:       100,
		Weight:      0.2,
		Description: "Syntax conforms to email standards.",
	})

	if dnsUnavailable {
		// Do not penalize score when DNS data source is unavailable; lower confidence instead.
		confidence = 0.35
		components = append(components, ScoreComponent{
			Name:        "domain_reachability",
			Score:       100,
			Weight:      0.3,
			Description: "DNS lookup unavailable; score unpenalized, confidence reduced.",
		})
	} else if !result.DomainExists {
		score -= 40
		components = append(components, ScoreComponent{
			Name:        "domain_reachability",
			Score:       0,
			Weight:      0.3,
			Impact:      40,
			Description: "Domain has no valid DNS records.",
		})
	} else {
		confidence += 0.2
		components = append(components, ScoreComponent{
			Name:        "domain_reachability",
			Score:       100,
			Weight:      0.3,
			Description: "Domain is active in DNS.",
		})

		if result.HasMX {
			confidence += 0.1
			components = append(components, ScoreComponent{
				Name:        "mail_exchanger",
				Score:       100,
				Weight:      0.2,
				Description: "Designated MX records found.",
			})
		} else if result.HasAFallback {
			score -= 10
			components = append(components, ScoreComponent{
				Name:        "mail_exchanger",
				Score:       60,
				Weight:      0.2,
				Impact:      10,
				Description: "Relies on legacy A/AAAA fallback.",
			})
		} else {
			score -= 30
			components = append(components, ScoreComponent{
				Name:        "mail_exchanger",
				Score:       0,
				Weight:      0.2,
				Impact:      30,
				Description: "No mail exchange routing available.",
			})
		}
	}

	if result.IsDisposable {
		score -= 40
		components = append(components, ScoreComponent{
			Name:        "disposable_provider",
			Score:       0,
			Weight:      0.2,
			Impact:      40,
			Description: "Identified as temporary/disposable email service.",
		})
	}

	if result.Suspicious && len(result.SuspiciousFlags) > 0 {
		deduction := float64(len(result.SuspiciousFlags)) * 5
		if deduction > 20 {
			deduction = 20
		}
		score -= deduction
		components = append(components, ScoreComponent{
			Name:        "pattern_heuristics",
			Score:       100 - deduction*4,
			Weight:      0.1,
			Impact:      deduction,
			Description: fmt.Sprintf("Suspicious patterns: %s", strings.Join(result.SuspiciousFlags, ", ")),
		})
	}

	if len(result.Homoglyphs) > 0 {
		score -= 25
		components = append(components, ScoreComponent{
			Name:        "homoglyph_detection",
			Score:       0,
			Weight:      0.1,
			Impact:      25,
			Description: "Domain contains lookalike Unicode homoglyphs.",
		})
	}

	if len(result.SimilarDomains) > 0 {
		score -= 10
		components = append(components, ScoreComponent{
			Name:        "typo_similarity",
			Score:       50,
			Weight:      0.1,
			Impact:      10,
			Description: fmt.Sprintf("Domain closely resembles %s.", result.SimilarDomains[0].Domain),
		})
	}

	if score < 0 {
		score = 0
	}
	if confidence > 1.0 {
		confidence = 1.0
	}

	return Score{
		Value:       score,
		Category:    ScoreEmailQuality,
		Confidence:  confidence,
		Components:  components,
		Explanation: fmt.Sprintf("Email quality score: %.0f/100 (confidence: %.0f%%).", score, confidence*100),
		Timestamp:   now,
	}
}
