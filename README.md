# MailSentinel

Email reputation, DNS posture, and sender authentication intelligence platform in Go.

MailSentinel consists of a standalone Go library (`pkg/mailsentinel`), optional RDAP/threat-intel/cache adapters (`adapters/`), a CLI (`cmd/cli`), and a multi-tenant REST API server (`cmd/api`) backed by PostgreSQL and Redis. Every finding carries explicit evidence, confidence, limitations, and timestamps.

## Implemented Components

- **Standalone Go Library (`pkg/mailsentinel`)**
  - Thread-safe `Scanner` with functional options (`WithTimeout`, `WithDNSResolver`, `WithCustomResolver`, `WithCache`, `WithStorage`, `WithProviders`, `WithRDAPClient`, `WithDNSBLs`, `WithDisposableChecker`, `WithScoringWeights`, `WithProviderWeights`)
  - Email checks: RFC syntax validation, Unicode NFC normalization, IDNA punycode handling, plus-addressing, role-based prefix detection, disposable/free provider classification, Unicode homoglyphs, and Damerau-Levenshtein typo similarity
  - DNS resolver (`miekg/dns`): `A`, `AAAA`, `MX`, `NS`, `TXT`, `CAA`, `SOA`, `PTR`, `CNAME`, and `DNSSEC` AD-flag inspection with retries and bounded TTL caching
  - Email authentication analyzers: recursive SPF include-chain & cycle/void-lookup checks, selector-based DKIM key strength & algorithm validation, DMARC policy/alignment/URI validation, BIMI, MTA-STS, and TLS-RPT
  - IP reputation: reverse DNS, FCrDNS, IPv4/IPv6 concurrent DNSBL queries (with Spamhaus policy-error code filtering), and clear risk tiers (`clean`, `listed`, `suspicious`, `confirmed_malicious`)
  - Explainable `ScoringEngine`: 0–100 normalized scores across Email Quality, Domain Security, IP Reputation, Authentication, Threat Intelligence, and Overall Assessment

- **Adapters (`adapters/`)**
  - `adapters/rdap`: SSRF-safe IANA RDAP bootstrap and domain/IP registration/ASN lookups with caching and rate limiting
  - `adapters/reputation`: `ResilientProvider` (token-bucket rate limiter, circuit breaker, exponential backoff, TTL cache) and adapters for AbuseIPDB, VirusTotal, Google Safe Browsing, URLhaus, OpenPhish, and Spamhaus DQS
  - `adapters/cache/redis`: Redis `CacheBackend` and fixed-window distributed rate limiter

- **REST API & Storage (`cmd/api`, `internal/api`, `internal/auth`, `internal/storage`, `migrations/`)**
  - Chi `/api/v1` router with OpenAPI 3.1 spec ([docs/openapi.yaml](docs/openapi.yaml))
  - Argon2id password hashing, JWT access/refresh tokens, SHA-256 hashed API keys, organization-scoped RBAC, and audit logging
  - PostgreSQL schema & embedded transactional migration runner (`migrations/`) plus in-memory store fallback for standalone dev/testing
  - Security middlewares: `X-Request-ID`, strict security headers, 1 MiB body limits, rate limiting, idempotency keys, Prometheus `/metrics`, and structured `slog` logging with email redaction
  - Privacy-first: checked email addresses are not stored by default; explicit history opt-in persists HMAC-SHA256 hashes only

- **CLI (`cmd/cli`)**
  - Commands: `email check|analyze`, `domain check|analyze|dns|mx|spf|dkim|dmarc`, `ip check|reputation`, `report`
  - Formats: `text`, `json`, `yaml`, `csv`

- **Web Interface (`web/`, `internal/ui/`)**
  - Dark-themed Go `html/template` + HTMX + Tailwind CSS + Chart.js dashboard served directly by `cmd/api`
  - Pages: `/dashboard`, `/email`, `/domain`, `/ip`, `/monitoring` (scheduled checks, DNS drift timeline, alert acknowledgment), `/dmarc` (RFC 7489 XML/gzip report analyzer & history), `/threats` (lookalike domain generator & provider status), and `/settings` (API keys, alert channels & retention settings)

- **Multi-Language Plug-and-Play SDKs (`cmd/cshared`, `sdks/`)**
  - Standalone C-shared FFI library (`libmailsentinel.so` / `.dylib` / `.dll` + `mailsentinel.h`) exposing in-process checks to any language without running PostgreSQL or the API server
  - SDKs for **C/C++**, **Python** (`ctypes`), **Node.js/TypeScript** (`@meetsoni15/mailsentinel`), **Rust**, **Java** (Maven), **Ruby** (`Fiddle`), **C#/.NET**, and **PHP** (`ext-ffi`), with automated GitHub Packages & Release publishing (`.github/workflows/sdk-release.yml`)

- **Background Worker & Alerting (`cmd/worker`, `internal/monitoring/`, `internal/notifications/`)**
  - Continuous domain monitoring scheduler with canonical SHA-256 DNS/auth snapshot diffing (`spf_changed`, `dmarc_changed`, `mx_changed`, `ns_changed`, `score_dropped`)
  - Alert dispatcher with SSRF-safe HMAC-SHA256 webhooks, Slack webhooks, optional SMTP email notifications, and 1-hour deduplication
  - Worker health & readiness endpoints (`/health`, `/ready`) on `:8081` (`MAILSENTINEL_WORKER_ADDR`)
  - Double-submit CSRF protection and `HttpOnly` JWT session cookies

## Quick Start

### Library & CLI

```sh
go build -o bin/mailsentinel ./cmd/cli
./bin/mailsentinel email check user@example.com
./bin/mailsentinel domain analyze example.com --format json
./bin/mailsentinel ip reputation 93.184.216.34
```

### API Server & Web UI

```sh
go build -o bin/mailsentinel-api ./cmd/api

# Optional PostgreSQL migrations + server startup (falls back to in-memory store if DSN unset)
MAILSENTINEL_DATABASE_DSN="postgres://user:pass@localhost:5432/mailsentinel?sslmode=disable" \
  ./bin/mailsentinel-api migrate up

./bin/mailsentinel-api
# Open http://localhost:8080/ in a browser for the Web UI or /api/v1/ for the REST API

# Optional background monitoring & alerting worker (uses same DB DSN)
go build -o bin/mailsentinel-worker ./cmd/worker
./bin/mailsentinel-worker
```

## Deployment & CI/CD

- **Docker Compose**: Run `cp .env.example .env && docker compose up -d --build` (add `--profile cloudflare` for Cloudflare Tunnel or `--profile observability` for Prometheus)
- **Kubernetes**: Apply `deployments/kubernetes/secrets.example.yaml` + `kubectl apply -k deployments/kubernetes/`
- **Terraform & Cloudflare**: Provision Kubernetes deployments (`deployments/terraform/`) or Cloudflare Zero Trust Tunnel + WAF rules (`deployments/cloudflare/terraform/`) and edge proxy Workers (`deployments/cloudflare/worker/`)
- **GitHub Actions**: CI workflow (`.github/workflows/ci.yml`) runs `gofmt`, `go vet`, `golangci-lint`, `-race` tests, fuzz smoke tests, `govulncheck`, Docker builds, and Terraform format checks; tagged `v*.*.*` releases trigger `.github/workflows/release.yml`

## Documentation

- [Architecture](docs/architecture.md)
- [Library Guide](docs/library-guide.md) & [Multi-Language SDKs](sdks/README.md)
- [CLI Reference](docs/cli-reference.md)
- [REST API Reference](docs/api-reference.md) & [OpenAPI 3.1 Spec](docs/openapi.yaml)
- [Configuration Reference](docs/configuration.md)
- [Security & Privacy Model](docs/security.md)
- [Providers Guide](docs/providers.md)
- [Deployment Guide](docs/deployment.md) & [Cloudflare Guide](deployments/cloudflare/README.md)
- [Changelog](CHANGELOG.md)

## Development

```sh
make test-race
make vet
make build-cli
make build-api
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
