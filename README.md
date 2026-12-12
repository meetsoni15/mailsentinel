# MailSentinel

Email reputation, DNS posture, and sender authentication intelligence in Go.

MailSentinel is built around a standalone Go library (`pkg/mailsentinel`) with optional RDAP and threat-intelligence adapters (`adapters/`) and a CLI (`cmd/cli`). Every finding carries explicit evidence, confidence, limitations, and timestamps.

## Implemented Features (Milestones 1 & 2)

- **Standalone Go Library (`pkg/mailsentinel`)**
  - Thread-safe `Scanner` with functional options (`WithTimeout`, `WithDNSResolver`, `WithCustomResolver`, `WithCache`, `WithStorage`, `WithProviders`, `WithRDAPClient`, `WithDNSBLs`, `WithDisposableChecker`, `WithScoringWeights`, `WithProviderWeights`)
  - Email checks: RFC-aware syntax validation, Unicode NFC normalization, IDNA punycode handling, plus-addressing, role-based prefix checks, disposable/free provider detection (`DisposableList` with `LoadReader`), Unicode homoglyphs, and Damerau-Levenshtein typo similarity
  - DNS resolver (`miekg/dns`): `A`, `AAAA`, `MX`, `NS`, `TXT`, `CAA`, `SOA`, `PTR`, `CNAME`, and `DNSSEC` AD-flag inspection with retries and bounded TTL caching
  - Email authentication analyzers: recursive SPF include-chain & cycle/void-lookup checks, selector-based DKIM key strength & algorithm validation, DMARC policy/alignment/URI validation, BIMI, MTA-STS, and TLS-RPT
  - IP reputation: reverse DNS, FCrDNS, IPv4/IPv6 concurrent DNSBL queries (with Spamhaus policy-error code filtering), and clear risk tiers (`clean`, `listed`, `suspicious`, `confirmed_malicious`)
  - Explainable `ScoringEngine`: 0–100 normalized scores across Email Quality, Domain Security, IP Reputation, Authentication, Threat Intelligence, and Overall Assessment, with diminishing deductions, provider reliability weights, historical delta comparison (`CompareScores`), and missing-data neutrality (confidence penalty only)
- **Adapters (`adapters/`)**
  - `adapters/rdap`: SSRF-safe IANA RDAP bootstrap and domain/IP registration/ASN lookups with caching and rate limiting
  - `adapters/reputation`: `ResilientProvider` (token-bucket rate limiter, circuit breaker, exponential backoff, TTL cache) and adapters for AbuseIPDB, VirusTotal, Google Safe Browsing, URLhaus, OpenPhish, and Spamhaus DQS
- **CLI (`cmd/cli`)**
  - Commands: `email check|analyze`, `domain check|analyze|dns|mx|spf|dkim|dmarc`, `ip check|reputation`, `report`
  - Formats: `text`, `json`, `yaml`, `csv`
  - Config (`--config` / `~/.mailsentinel.yaml`), environment variables (`MAILSENTINEL_FORMAT`, `MAILSENTINEL_DNS_RESOLVER`, `MAILSENTINEL_TIMEOUT`, `MAILSENTINEL_*_KEY`), and CI exit codes (`--fail-on-risk`)

## Design Boundaries

- Checks do **not** connect to SMTP servers to probe mailboxes or claim mailbox existence.
- DKIM selectors are never brute-forced; callers supply the selector to inspect.
- Unavailable data sources reduce confidence rather than penalizing scores.
- Outbound HTTP adapters enforce dial-time IP validation against private/loopback/link-local ranges to prevent SSRF and DNS rebinding.

## Quick Start

```sh
go build -o bin/mailsentinel ./cmd/cli

./bin/mailsentinel email check user@example.com
./bin/mailsentinel domain analyze example.com --format json
./bin/mailsentinel ip reputation 93.184.216.34
```

## Development

```sh
make test-race
make vet
make build-cli
```

## Roadmap

See [plan.md](plan.md) for Milestones 3–6 covering PostgreSQL persistence, REST API, HTMX web interface, continuous monitoring, DMARC XML analytics, and container/Kubernetes deployment.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
