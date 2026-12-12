# Threat Intelligence & RDAP Providers

MailSentinel isolates external intelligence behind `pkg/mailsentinel.ThreatProvider` and `pkg/mailsentinel.RDAPClient` interfaces.

## Built-In Resilience (`adapters/reputation`)

Wrapping any provider in `reputation.NewResilientProvider(...)` provides:
- Per-provider token-bucket rate limiting
- Sliding circuit breaker (`Closed` -> `Open` -> `HalfOpen`)
- Bounded exponential-backoff retries with context cancellation
- Optional shared TTL caching (`pkg/mailsentinel.Cache`, e.g., Redis)

When a provider returns an error or its circuit opens, MailSentinel records the provider unavailability as an explicit limitation and degrades confidence gracefully without lowering a target's security score.

## Supported Adapters

| Provider | Key Env Variable | Target Support | Notes |
|---|---|---|---|
| IANA RDAP Bootstrap | *(none required)* | Domains & IPs | SSRF-safe dialer, bounded 30m bootstrap cache |
| DNSBL (Spamhaus ZEN, Barracuda, SpamCop) | *(optional `MAILSENTINEL_SPAMHAUS_DQS_KEY`)* | IPv4 / IPv6 | Distinguishes `listed`, `suspicious`, `confirmed_malicious`, filters Spamhaus error codes `127.255.255.*` |
| AbuseIPDB v2 | `MAILSENTINEL_ABUSEIPDB_KEY` | IP | Requires free/paid API key |
| VirusTotal v3 | `MAILSENTINEL_VIRUSTOTAL_KEY` | Domain & IP | Respects VT rate quotas |
| Google Safe Browsing v4 | `MAILSENTINEL_SAFEBROWSING_KEY` | Domain | Malware/phishing lookup |
| URLhaus | `MAILSENTINEL_URLHAUS_KEY` | Domain & IP | abuse.ch feed |
| OpenPhish | *(none required)* | Domain | Public phishing feed |
