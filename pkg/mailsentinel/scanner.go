package mailsentinel

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/text/unicode/norm"
)

// Scanner is the primary entry point for MailSentinel intelligence checks.
// It is safe for concurrent use by multiple goroutines.
type Scanner struct {
	cfg               *scannerConfig
	resolver          DNSResolver
	disposableChecker DisposableChecker
	scoring           *ScoringEngine
	closers           []io.Closer
	closed            atomic.Bool
	closeOnce         sync.Once
}

// New creates a new Scanner with the given options.
func New(opts ...Option) (*Scanner, error) {
	cfg := defaultConfig()
	for _, opt := range opts {
		if err := opt(cfg); err != nil {
			return nil, err
		}
	}

	s := &Scanner{
		cfg:     cfg,
		scoring: NewScoringEngine(cfg.scoringWeights, cfg.providerWeights),
	}

	if cfg.customResolver != nil {
		s.resolver = cfg.customResolver
	} else {
		resolverOpts := []ResolverOption{
			WithQueryTimeout(cfg.timeout),
		}
		if cfg.dnsServer != "" {
			resolverOpts = append(resolverOpts, WithServerAddr(cfg.dnsServer))
		}
		dr := NewDefaultResolver(resolverOpts...)
		s.resolver = dr
		s.closers = append(s.closers, dr)
	}

	if cfg.cache != nil {
		s.resolver = newCachedResolver(s.resolver, cfg.cache, 5*time.Minute)
	}

	if cfg.disposableChecker != nil {
		s.disposableChecker = cfg.disposableChecker
	} else {
		s.disposableChecker = NewDisposableList(cfg.extraDisposable...)
	}

	return s, nil
}

// Close releases resources held by the Scanner.
func (s *Scanner) Close() error {
	var firstErr error
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		for _, c := range s.closers {
			if err := c.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	})
	return firstErr
}

func (s *Scanner) checkClosed() error {
	if s.closed.Load() {
		return ErrScannerClosed
	}
	return nil
}

func (s *Scanner) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, s.cfg.timeout)
}

func (s *Scanner) isDisposable(ctx context.Context, domain string) bool {
	if s.disposableChecker == nil {
		return isDisposableDomain(domain)
	}
	return s.disposableChecker.IsDisposable(ctx, domain)
}

func normalizeDomain(raw string) (string, error) {
	d := norm.NFC.String(strings.TrimSpace(raw))
	d = strings.TrimSuffix(d, ".")
	d = strings.ToLower(d)
	if d == "" {
		return "", ErrInvalidDomain
	}
	if err := validateDomain(d); err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidDomain, err)
	}
	ascii, err := idna.Lookup.ToASCII(d)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidDomain, err)
	}
	return ascii, nil
}

// CheckEmail performs an email address check including RFC syntax validation,
// domain verification, MX lookup, disposable detection, and role detection.
func (s *Scanner) CheckEmail(ctx context.Context, email string) (*EmailCheckResult, error) {
	if err := s.checkClosed(); err != nil {
		return nil, err
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	res, err := s.checkEmailAddress(ctx, email)
	if err != nil {
		return nil, err
	}
	res.Metadata.DNSResolver = s.cfg.dnsServer

	if s.cfg.storage != nil {
		_ = s.cfg.storage.StoreEmailCheck(ctx, res)
	}
	return res, nil
}

// CheckDomain performs a domain check including DNS resolution, nameserver/MX
// infrastructure checks, optional RDAP lookup, and security scoring.
func (s *Scanner) CheckDomain(ctx context.Context, rawDomain string) (*DomainCheckResult, error) {
	if err := s.checkClosed(); err != nil {
		return nil, err
	}
	domain, err := normalizeDomain(rawDomain)
	if err != nil {
		return nil, err
	}

	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	start := time.Now()
	now := time.Now().UTC()

	dns, err := lookupAllRecords(ctx, s.resolver, domain)
	if err != nil {
		return nil, &CheckError{Op: "CheckDomain", Target: domain, Message: "DNS lookup failed", Err: err}
	}

	var findings []Finding
	exists := len(dns.A) > 0 || len(dns.AAAA) > 0 || len(dns.MX) > 0 || len(dns.NS) > 0
	if !exists {
		findings = append(findings, Finding{
			ID:          "domain_no_records",
			Category:    CategoryDNS,
			Severity:    SeverityHigh,
			Title:       "Domain has no DNS records",
			Description: "No A, AAAA, MX, or NS records were found for this domain.",
			Confidence:  0.9,
			Timestamp:   now,
		})
	}

	if len(dns.NS) == 1 {
		findings = append(findings, Finding{
			ID:             "domain_single_ns",
			Category:       CategoryInfrastructure,
			Severity:       SeverityLow,
			Title:          "Single authoritative nameserver",
			Description:    "Only one NS record is configured, reducing DNS resilience.",
			Confidence:     0.95,
			Recommendation: "Publish at least two geographically diverse nameservers.",
			Timestamp:      now,
		})
	}

	if len(dns.CAA) == 0 && exists {
		findings = append(findings, Finding{
			ID:             "domain_no_caa",
			Category:       CategoryDNS,
			Severity:       SeverityInfo,
			Title:          "No CAA records published",
			Description:    "Certification Authority Authorization (CAA) records are not configured to restrict certificate issuance.",
			Confidence:     0.9,
			Recommendation: "Publish CAA records specifying authorized certificate authorities.",
			Timestamp:      now,
		})
	}

	isDisp := s.isDisposable(ctx, domain)
	if isDisp {
		findings = append(findings, Finding{
			ID:          "domain_disposable_provider",
			Category:    CategoryDomain,
			Severity:    SeverityHigh,
			Title:       "Disposable email domain",
			Description: "Domain is listed as a known disposable email provider.",
			Confidence:  0.95,
			Timestamp:   now,
		})
	}

	if sim := detectSimilarDomains(domain); len(sim) > 0 {
		findings = append(findings, Finding{
			ID:          "domain_lookalike_similarity",
			Category:    CategoryDomain,
			Severity:    SeverityMedium,
			Title:       "Lookalike domain similarity detected",
			Description: fmt.Sprintf("Domain '%s' is typographically similar to '%s' (similarity %.0f%%).", domain, sim[0].Domain, sim[0].Similarity*100),
			Confidence:  0.8,
			Timestamp:   now,
		})
	}

	dnssec := false
	if s.cfg.dnssecCheck {
		dnssec, _ = s.resolver.HasDNSSEC(ctx, domain)
	}

	signalsTotal := 3 // DNS, DNSSEC, RDAP
	signalsAvailable := 2
	var rdapInfo *RDAPInfo
	var limitations []string

	if s.cfg.rdapClient != nil {
		info, rErr := s.cfg.rdapClient.LookupDomain(ctx, domain)
		if rErr == nil && info != nil {
			rdapInfo = info
			signalsAvailable++
			if info.RegistrationDate != nil && info.DomainAgeDays >= 0 {
				if info.DomainAgeDays < 30 {
					findings = append(findings, Finding{
						ID:          "domain_newly_registered_critical",
						Category:    CategoryDomain,
						Severity:    SeverityHigh,
						Title:       "Very newly registered domain (<30 days)",
						Description: fmt.Sprintf("RDAP registration date indicates this domain is %d days old.", info.DomainAgeDays),
						Evidence: []Evidence{{
							Source:    "rdap",
							Key:       "registration_date",
							Value:     info.RegistrationDate.Format(time.RFC3339),
							Timestamp: now,
						}},
						Confidence: 0.9,
						Timestamp:  now,
					})
				} else if info.DomainAgeDays < 90 {
					findings = append(findings, Finding{
						ID:          "domain_newly_registered",
						Category:    CategoryDomain,
						Severity:    SeverityMedium,
						Title:       "Recently registered domain (<90 days)",
						Description: fmt.Sprintf("RDAP registration date indicates this domain is %d days old.", info.DomainAgeDays),
						Confidence:  0.85,
						Timestamp:   now,
					})
				}
			}
		} else if rErr != nil {
			limitations = append(limitations, "RDAP lookup unavailable: "+rErr.Error())
		}
	}

	score := s.scoring.ScoreFindings(ScoreDomainSecurity, findings, signalsAvailable, signalsTotal)

	result := &DomainCheckResult{
		Domain:         domain,
		Exists:         exists,
		DNS:            *dns,
		DNSSEC:         dnssec,
		RDAP:           rdapInfo,
		IsDisposable:   isDisp,
		IsFreeProvider: defaultFreeProviders[domain],
		Findings:       findings,
		Score:          score,
		Metadata: CheckMetadata{
			CheckedAt:   now,
			DurationMs:  time.Since(start).Milliseconds(),
			DNSResolver: s.cfg.dnsServer,
			Limitations: limitations,
		},
	}

	if s.cfg.storage != nil {
		_ = s.cfg.storage.StoreDomainCheck(ctx, result)
	}

	return result, nil
}

// CheckIP performs reverse DNS, forward-confirmed rDNS, concurrent DNSBL lookups,
// optional RDAP network/ASN resolution, and optional reputation provider queries.
func (s *Scanner) CheckIP(ctx context.Context, ip string) (*IPCheckResult, error) {
	if err := s.checkClosed(); err != nil {
		return nil, err
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	start := time.Now()
	now := time.Now().UTC()
	ip = strings.TrimSpace(ip)
	version := IPVersion(ip)
	if version == 0 {
		return nil, ErrInvalidIP
	}

	var findings []Finding
	var limitations []string
	signalsTotal := 3 // rDNS, DNSBLs, RDAP/Reputation
	signalsAvailable := 1

	ptrs, _ := s.resolver.LookupPTR(ctx, ip)
	fcrdns := false

	for _, ptr := range ptrs {
		aRecords, err := s.resolver.LookupA(ctx, ptr)
		if err == nil {
			for _, a := range aRecords {
				if a == ip {
					fcrdns = true
					break
				}
			}
		}
		if !fcrdns {
			aaaaRecords, err := s.resolver.LookupAAAA(ctx, ptr)
			if err == nil {
				for _, aaaa := range aaaaRecords {
					if aaaa == ip {
						fcrdns = true
						break
					}
				}
			}
		}
		if fcrdns {
			break
		}
	}

	if len(ptrs) == 0 {
		findings = append(findings, Finding{
			ID:          "ip_no_rdns",
			Category:    CategoryIP,
			Severity:    SeverityMedium,
			Title:       "No reverse DNS (PTR) record",
			Description: "No PTR record was found. Legitimate mail infrastructure typically requires valid rDNS.",
			Confidence:  0.9,
			Timestamp:   now,
		})
	} else if !fcrdns {
		findings = append(findings, Finding{
			ID:          "ip_no_fcrdns",
			Category:    CategoryIP,
			Severity:    SeverityMedium,
			Title:       "Forward-confirmed reverse DNS (FCrDNS) failed",
			Description: "The PTR record does not resolve back to the originating IP address.",
			Confidence:  0.9,
			Timestamp:   now,
		})
	}

	// DNSBL lookups
	var blacklists []BlacklistResult
	listedCount := 0
	if len(s.cfg.dnsbls) > 0 {
		signalsAvailable++
		blResults, blFindings := s.checkDNSBLs(ctx, ip, s.cfg.dnsbls)
		blacklists = blResults
		findings = append(findings, blFindings...)
		for _, b := range blResults {
			if b.Listed {
				listedCount++
			}
		}
	}

	// Optional RDAP IP network/ASN metadata
	var netInfo *IPNetworkInfo
	var asnInfo *ASNInfo
	if s.cfg.rdapClient != nil {
		if info, err := s.cfg.rdapClient.LookupIP(ctx, ip); err == nil && info != nil {
			netInfo = info
			asnInfo = info.ASN
			signalsAvailable++
		} else if err != nil {
			limitations = append(limitations, "IP RDAP lookup unavailable: "+err.Error())
		}
	}

	// Optional threat intel providers
	var repResult *ReputationResult
	var repFindings []Finding
	if s.cfg.reputationChecks && len(s.cfg.providers) > 0 {
		if r, err := s.CheckReputation(ctx, ip); err == nil {
			repResult = r
			repFindings = r.Findings
			findings = append(findings, r.Findings...)
		}
	}

	classification := classifyIP(listedCount, repFindings)
	score := s.scoring.ScoreFindings(ScoreIPReputation, findings, signalsAvailable, signalsTotal)

	result := &IPCheckResult{
		IP:             ip,
		Version:        version,
		Classification: classification,
		ReverseDNS:     ptrs,
		FCrDNS:         fcrdns,
		ASN:            asnInfo,
		Network:        netInfo,
		Blacklists:     blacklists,
		BlacklistCount: listedCount,
		TotalChecked:   len(blacklists),
		Reputation:     repResult,
		Findings:       findings,
		Score:          score,
		Metadata: CheckMetadata{
			CheckedAt:   now,
			DurationMs:  time.Since(start).Milliseconds(),
			DNSResolver: s.cfg.dnsServer,
			Limitations: limitations,
		},
	}

	if s.cfg.storage != nil {
		_ = s.cfg.storage.StoreIPCheck(ctx, result)
	}

	return result, nil
}

// CheckSPF analyzes the SPF record for the given domain.
func (s *Scanner) CheckSPF(ctx context.Context, rawDomain string) (*SPFResult, error) {
	if err := s.checkClosed(); err != nil {
		return nil, err
	}
	domain, err := normalizeDomain(rawDomain)
	if err != nil {
		return nil, err
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	return s.analyzeSPF(ctx, domain)
}

// CheckDKIM analyzes the DKIM record for the given domain and selector.
func (s *Scanner) CheckDKIM(ctx context.Context, rawDomain, selector string) (*DKIMResult, error) {
	if err := s.checkClosed(); err != nil {
		return nil, err
	}
	domain, err := normalizeDomain(rawDomain)
	if err != nil {
		return nil, err
	}
	selector = strings.TrimSpace(selector)
	if selector == "" {
		return nil, ErrInvalidSelector
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	return s.analyzeDKIM(ctx, domain, selector)
}

// CheckDMARC analyzes the DMARC record for the given domain.
func (s *Scanner) CheckDMARC(ctx context.Context, rawDomain string) (*DMARCResult, error) {
	if err := s.checkClosed(); err != nil {
		return nil, err
	}
	domain, err := normalizeDomain(rawDomain)
	if err != nil {
		return nil, err
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	return s.analyzeDMARC(ctx, domain)
}

// CheckMX checks the mail exchange capability and MX configuration.
func (s *Scanner) CheckMX(ctx context.Context, rawDomain string) (*MXResult, error) {
	if err := s.checkClosed(); err != nil {
		return nil, err
	}
	domain, err := normalizeDomain(rawDomain)
	if err != nil {
		return nil, err
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	start := time.Now()
	now := time.Now().UTC()
	result := &MXResult{
		Domain: domain,
		Metadata: CheckMetadata{
			CheckedAt:   now,
			DNSResolver: s.cfg.dnsServer,
		},
	}

	mxRecords, err := s.resolver.LookupMX(ctx, domain)
	if err == nil && len(mxRecords) > 0 {
		result.HasMX = true
		for _, mx := range mxRecords {
			record := MXRecord{
				Host:     mx.Host,
				Priority: mx.Pref,
			}
			ips, _ := s.resolver.LookupA(ctx, mx.Host)
			ipv6, _ := s.resolver.LookupAAAA(ctx, mx.Host)
			record.IPs = append(ips, ipv6...)
			result.Records = append(result.Records, record)

			if len(record.IPs) == 0 {
				result.Findings = append(result.Findings, Finding{
					ID:          "mx_unresolvable_host",
					Category:    CategoryDNS,
					Severity:    SeverityHigh,
					Title:       "MX host does not resolve",
					Description: fmt.Sprintf("Mail exchanger %s has no A or AAAA records.", mx.Host),
					Confidence:  0.95,
					Timestamp:   now,
				})
			}
		}
	}

	if !result.HasMX {
		aRecords, _ := s.resolver.LookupA(ctx, domain)
		aaaaRecords, _ := s.resolver.LookupAAAA(ctx, domain)
		if len(aRecords) > 0 || len(aaaaRecords) > 0 {
			result.HasFallback = true
			result.Findings = append(result.Findings, Finding{
				ID:             "mx_fallback_a",
				Category:       CategoryDNS,
				Severity:       SeverityLow,
				Title:          "No MX record; fallback to A/AAAA",
				Description:    "Mail delivery falls back to host address per RFC 5321.",
				Confidence:     0.95,
				Recommendation: "Publish explicit MX records.",
				Timestamp:      now,
			})
		} else {
			result.Findings = append(result.Findings, Finding{
				ID:          "mx_no_mail_capability",
				Category:    CategoryDNS,
				Severity:    SeverityInfo,
				Title:       "Domain cannot receive email",
				Description: "No MX, A, or AAAA records exist for mail routing.",
				Confidence:  0.9,
				Timestamp:   now,
			})
		}
	} else if len(result.Records) == 1 {
		result.Findings = append(result.Findings, Finding{
			ID:             "mx_single_point_of_failure",
			Category:       CategoryInfrastructure,
			Severity:       SeverityLow,
			Title:          "Single MX record configured",
			Description:    "Domain has only one mail exchanger; lacks redundancy.",
			Confidence:     1.0,
			Recommendation: "Configure a secondary backup MX server.",
			Timestamp:      now,
		})
	}

	result.Metadata.DurationMs = time.Since(start).Milliseconds()
	return result, nil
}

// CheckReputation queries configured threat intelligence providers.
func (s *Scanner) CheckReputation(ctx context.Context, target string) (*ReputationResult, error) {
	if err := s.checkClosed(); err != nil {
		return nil, err
	}
	if len(s.cfg.providers) == 0 {
		return nil, &CheckError{
			Op:      "CheckReputation",
			Target:  target,
			Message: "no reputation providers configured",
			Err:     ErrProviderUnavailable,
		}
	}

	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	start := time.Now()
	now := time.Now().UTC()
	var allFindings []Finding
	var providerResults []ProviderResult
	var providerNames []string
	availableCount := 0

	for _, p := range s.cfg.providers {
		providerNames = append(providerNames, p.Name())
		if !p.Available() {
			providerResults = append(providerResults, ProviderResult{
				Provider:  p.Name(),
				Available: false,
				FetchedAt: now,
				Error:     "provider unavailable",
			})
			continue
		}

		var findings []Finding
		var err error

		if IPVersion(target) > 0 {
			findings, err = p.CheckIP(ctx, target)
		} else {
			findings, err = p.CheckDomain(ctx, target)
		}

		pr := ProviderResult{
			Provider:  p.Name(),
			Available: true,
			FetchedAt: now,
		}
		if err != nil {
			pr.Error = err.Error()
		} else {
			availableCount++
			pr.Findings = findings
			allFindings = append(allFindings, findings...)
		}
		providerResults = append(providerResults, pr)
	}

	score := s.scoring.ScoreFindings(ScoreThreatIntelligence, allFindings, availableCount, len(s.cfg.providers))

	return &ReputationResult{
		Target:    target,
		Findings:  allFindings,
		Providers: providerResults,
		Score:     score,
		Metadata: CheckMetadata{
			CheckedAt:  now,
			DurationMs: time.Since(start).Milliseconds(),
			Providers:  providerNames,
		},
	}, nil
}

// AnalyzeDomain performs a complete domain intelligence analysis combining
// DNS, RDAP, authentication (SPF, DMARC, BIMI, MTA-STS, TLS-RPT), and
// threat intelligence into explainable category and overall scores.
func (s *Scanner) AnalyzeDomain(ctx context.Context, rawDomain string) (*DomainAnalysis, error) {
	if err := s.checkClosed(); err != nil {
		return nil, err
	}
	domain, err := normalizeDomain(rawDomain)
	if err != nil {
		return nil, err
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	start := time.Now()
	now := time.Now().UTC()
	var allFindings []Finding
	categoryScores := make(map[ScoreCategory]Score)

	domCheck, err := s.CheckDomain(ctx, domain)
	if err != nil {
		return nil, err
	}
	allFindings = append(allFindings, domCheck.Findings...)
	categoryScores[ScoreDomainSecurity] = domCheck.Score

	auth := &AuthenticationResult{}
	var authFindings []Finding
	authSignals := 0

	if spfRes, err := s.analyzeSPF(ctx, domain); err == nil {
		auth.SPF = spfRes
		authSignals++
		authFindings = append(authFindings, spfRes.Findings...)
		allFindings = append(allFindings, spfRes.Findings...)
	}

	if dmarcRes, err := s.analyzeDMARC(ctx, domain); err == nil {
		auth.DMARC = dmarcRes
		authSignals++
		authFindings = append(authFindings, dmarcRes.Findings...)
		allFindings = append(allFindings, dmarcRes.Findings...)
	}

	if bimiRes, err := s.analyzeBIMI(ctx, domain); err == nil {
		auth.BIMI = bimiRes
	}
	if mtastsRes, err := s.analyzeMTASTS(ctx, domain); err == nil {
		auth.MTASTS = mtastsRes
	}
	if tlsrptRes, err := s.analyzeTLSRPT(ctx, domain); err == nil {
		auth.TLSRPT = tlsrptRes
	}

	categoryScores[ScoreAuthentication] = s.scoring.ScoreFindings(ScoreAuthentication, authFindings, authSignals, 2)

	var repRes *ReputationResult
	var providersUsed []string
	if s.cfg.reputationChecks && len(s.cfg.providers) > 0 {
		if r, err := s.CheckReputation(ctx, domain); err == nil {
			repRes = r
			providersUsed = r.Metadata.Providers
			allFindings = append(allFindings, r.Findings...)
			categoryScores[ScoreThreatIntelligence] = r.Score
		}
	}

	overall := s.scoring.ComputeOverall(categoryScores)
	categoryScores[ScoreOverall] = overall

	analysis := &DomainAnalysis{
		Domain:         domain,
		DNS:            domCheck.DNS,
		DNSSEC:         domCheck.DNSSEC,
		Authentication: auth,
		RDAP:           domCheck.RDAP,
		Reputation:     repRes,
		IsDisposable:   domCheck.IsDisposable,
		IsFreeProvider: domCheck.IsFreeProvider,
		Findings:       allFindings,
		Score:          overall,
		CategoryScores: categoryScores,
		Metadata: CheckMetadata{
			CheckedAt:   now,
			DurationMs:  time.Since(start).Milliseconds(),
			DNSResolver: s.cfg.dnsServer,
			Providers:   providersUsed,
			Limitations: domCheck.Metadata.Limitations,
		},
	}

	return analysis, nil
}

// AnalyzeEmail performs a comprehensive email address and domain analysis.
func (s *Scanner) AnalyzeEmail(ctx context.Context, email string) (*EmailAnalysis, error) {
	if err := s.checkClosed(); err != nil {
		return nil, err
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	emailRes, err := s.CheckEmail(ctx, email)
	if err != nil {
		return nil, err
	}

	analysis := &EmailAnalysis{
		EmailCheckResult: *emailRes,
	}

	lookupDomain := emailRes.Domain
	if emailRes.ASCIIDomain != "" {
		lookupDomain = emailRes.ASCIIDomain
	}

	if emailRes.SyntaxValid && lookupDomain != "" {
		if domAnalysis, err := s.AnalyzeDomain(ctx, lookupDomain); err == nil {
			analysis.DomainAnalysis = domAnalysis
			if domAnalysis.CategoryScores != nil {
				domAnalysis.CategoryScores[ScoreEmailQuality] = emailRes.Score
				domAnalysis.Score = s.scoring.ComputeOverall(domAnalysis.CategoryScores)
				domAnalysis.CategoryScores[ScoreOverall] = domAnalysis.Score
			}
		}
	}

	return analysis, nil
}
