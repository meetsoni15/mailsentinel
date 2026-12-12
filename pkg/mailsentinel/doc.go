// Package mailsentinel provides a standalone, reusable email reputation and
// security intelligence library.
//
// MailSentinel evaluates email addresses, domains, and sender IP infrastructure
// to produce structured, evidence-based security intelligence. It checks email
// syntax, DNS records, SPF/DKIM/DMARC authentication, domain reputation, IP
// blacklists, and more.
//
// The library works independently — no database, cache, or external service is
// required for core checks. Optional interfaces (StorageBackend, CacheBackend,
// ReputationProvider) enable persistence, caching, and threat intelligence
// integrations when needed.
//
// # Quick Start
//
//	scanner, err := mailsentinel.New(
//	    mailsentinel.WithTimeout(10 * time.Second),
//	    mailsentinel.WithDNSResolver("1.1.1.1:53"),
//	)
//	if err != nil {
//	    log.Fatal(err)
//	}
//	defer scanner.Close()
//
//	result, err := scanner.CheckEmail(ctx, "user@example.com")
//	if err != nil {
//	    log.Fatal(err)
//	}
//	fmt.Printf("Valid: %v, Score: %.0f\n", result.Valid, result.Score.Value)
//
// # Scoring
//
// All scores use a 0–100 scale where 100 means healthy / low observed risk
// and 0 means very high observed risk. Each score includes a confidence level
// (0.0–1.0) reflecting data completeness. Missing data reduces confidence but
// does not reduce the score.
//
// # Limitations
//
// MailSentinel does not verify mailbox existence. A passing syntax and DNS
// check does not guarantee that an email address exists or that messages will
// be delivered. The library does not connect to SMTP servers, brute-force DKIM
// selectors, or perform any intrusive probing.
package mailsentinel
