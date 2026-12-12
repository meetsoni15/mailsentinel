# MailSentinel — Implementation Plan

## Project Overview

**MailSentinel** is a production-quality, extensible Email Reputation & Security Intelligence Platform implemented in Go. It provides comprehensive email, domain, and sender infrastructure intelligence through four delivery surfaces: a reusable standalone Go library, a CLI application, a REST API, and a full web UI.

**Repository:** `github.com/meetsoni15/mailsentinel`  
**Language:** Go 1.23+  
**License:** TBD (recommend Apache 2.0 or BSL 1.1)

---

## Architecture Overview

```
┌──────────────────────────────────────────────────────────────────┐
│                        Delivery Layer                            │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────────────┐ │
│  │ Go Lib   │  │   CLI    │  │ REST API │  │     Web UI       │ │
│  │ (pkg/)   │  │ (cmd/cli)│  │(cmd/api) │  │ (web/templates)  │ │
│  └────┬─────┘  └────┬─────┘  └────┬─────┘  └────────┬─────────┘ │
│       │              │             │                  │           │
│  ┌────▼──────────────▼─────────────▼──────────────────▼─────────┐│
│  │                    Core Engine (internal/)                    ││
│  │  ┌─────────┐ ┌──────────┐ ┌───────────┐ ┌────────────────┐  ││
│  │  │ Email   │ │ Domain   │ │ IP Intel  │ │ Auth Analyzer  │  ││
│  │  │ Intel   │ │ Intel    │ │           │ │ (SPF/DKIM/     │  ││
│  │  │         │ │          │ │           │ │  DMARC/BIMI/   │  ││
│  │  │         │ │          │ │           │ │  MTA-STS)      │  ││
│  │  └─────────┘ └──────────┘ └───────────┘ └────────────────┘  ││
│  │  ┌─────────┐ ┌──────────┐ ┌───────────┐ ┌────────────────┐  ││
│  │  │ Scoring │ │ Monitor  │ │ Threat    │ │ DMARC Report   │  ││
│  │  │ Engine  │ │ Engine   │ │ Intel     │ │ Analyzer       │  ││
│  │  └─────────┘ └──────────┘ └───────────┘ └────────────────┘  ││
│  └──────────────────────────────────────────────────────────────┘│
│                                                                  │
│  ┌──────────────────────────────────────────────────────────────┐│
│  │                   Adapter Layer (adapters/)                  ││
│  │  DNS │ RDAP │ Reputation │ Storage │ Cache │ Notifications  ││
│  └──────────────────────────────────────────────────────────────┘│
└──────────────────────────────────────────────────────────────────┘
```

### Key Design Principles

1. **Library-first architecture**: All intelligence logic lives in the `pkg/mailsentinel` package. The CLI, API, and web UI are thin consumers.
2. **No mandatory infrastructure**: The standalone library works with zero external dependencies (no database, no Redis, no message queue).
3. **Pluggable everything**: DNS resolvers, storage backends, cache layers, threat intelligence providers — all interface-driven.
4. **Explainable results**: Every finding includes evidence, confidence, limitations, and timestamps. No black-box scores.
5. **Security by design**: The platform is a security product and must be built as one — CSRF, XSS, SQLi, SSRF protections, Argon2id, RBAC, audit logging.
6. **Honest reporting**: Never fabricate intelligence, never claim mailbox existence from SMTP, never penalize for missing data.

---

## Scoring Convention

- **Scale**: 0–100 normalized.
- **Direction**: 100 = healthy / low observed risk. 0 = very high observed risk.
- **Categories**: Email Quality, Domain Security, Sender IP Reputation, Email Authentication, Threat Intelligence, Overall Assessment.
- Each score includes: weighted components, confidence level, evidence list, score explanation, missing-data acknowledgment.

---

## Milestone 1: Foundation & Core Intelligence Library

**Goal:** A working Go library and CLI that can validate emails, check DNS/MX, analyze SPF/DKIM/DMARC, and return structured results — with unit tests.

### 1.1 Repository Initialization
- [x] Initialize Go module (`go.mod` with `github.com/meetsoni15/mailsentinel`)
- [x] Create project directory structure
- [x] Create `Makefile` with: `build`, `test`, `lint`, `fmt`, `vet`, `race`, `clean` targets
- [x] Create `.gitignore`
- [x] Create `README.md` (initial)
- [x] Set up `golangci-lint` configuration (`.golangci.yml`)
- [x] Pin all dependency versions

### 1.2 Core Types & Interfaces (`pkg/mailsentinel/`)
- [x] Define core result types (`EmailCheckResult`, `DomainCheckResult`, `IPCheckResult`, `SPFResult`, `DKIMResult`, `DMARCResult`, `Finding`, `Score`)
- [x] Define core interfaces (`DNSResolver`, `StorageBackend`, `CacheBackend`, `ReputationProvider`)
- [x] Define `Scanner` struct with functional options pattern
- [x] Define public API methods on Scanner
- [x] Define error types (structured, typed errors)

### 1.3 DNS Resolution Layer (`pkg/mailsentinel/dns.go`)
- [x] Implement DNS resolver (`DefaultResolver` via `miekg/dns`)
- [x] Implement custom DNS resolver (configurable server, e.g., `1.1.1.1:53`)
- [x] A, AAAA, MX, NS, TXT, CAA, SOA, PTR, CNAME lookups
- [x] Timeout and context cancellation
- [x] Retry with backoff
- [x] Result caching (in-memory, TTL-aware + `CacheBackend` adapter)
- [x] Unit tests with mock resolver

### 1.4 Email Address Intelligence (`pkg/mailsentinel/email.go`)
- [x] RFC 5321/5322 syntax validation
- [x] Internationalized domain (IDNA) support — punycode encoding/decoding
- [x] Unicode normalization (NFC)
- [x] Local part analysis (plus-addressing, role-based, suspicious patterns)
- [x] Domain analysis (DNS existence, MX/A fallback, disposable/free detection, homoglyph detection, Damerau-Levenshtein typo similarity)
- [x] Combined `EmailCheckResult` assembly
- [x] Unit tests and `FuzzParseEmail` fuzz test

### 1.5 SPF Analyzer (`pkg/mailsentinel/spf.go`)
- [x] SPF record discovery (`v=spf1`) & duplicate SPF record detection
- [x] Full syntax parsing (`all`, `include`, `a`, `mx`, `ptr`, `ip4`, `ip6`, `exists`, `redirect=`, `exp=`)
- [x] Include-chain recursive analysis with cycle detection
- [x] DNS lookup count (10-lookup limit) and void lookup (2-lookup limit) validation
- [x] Deprecated (`ptr`) and permissive (`+all`, `~all`, `?all`) policy diagnostics
- [x] Unit tests and `FuzzParseSPFRecord` fuzz test

### 1.6 DKIM Analyzer (`pkg/mailsentinel/dkim.go`)
- [x] Selector-based DNS TXT lookup (`selector._domainkey.domain`)
- [x] DKIM tag parsing, RSA/Ed25519 key parsing and length checks (<1024, <2048, >=2048)
- [x] Deprecated `sha1`, empty `p=` (revoked), and `t=y` (testing) detection
- [x] Unit tests (no selector brute-forcing)

### 1.7 DMARC Analyzer (`pkg/mailsentinel/dmarc.go`)
- [x] DMARC record discovery (`_dmarc.domain`) & duplicate record detection
- [x] Full record parsing (`v=DMARC1`, `p=`, `sp=`, `pct=`, `adkim=`, `aspf=`, `rua=`, `ruf=`, `fo=`, `ri=`)
- [x] Policy weakness scoring and reporting warnings
- [x] Unit tests and `FuzzParseDMARCTags` fuzz test

### 1.8 Additional Auth Checks (`pkg/mailsentinel/`)
- [x] BIMI record lookup (`default._bimi.domain`)
- [x] MTA-STS DNS indicator lookup (`_mta-sts.domain`)
- [x] TLS-RPT record lookup (`_smtp._tls.domain`)
- [x] CAA record lookup and DNSSEC AD-flag check

### 1.9 Public Library API (`pkg/mailsentinel/`)
- [x] `New(opts ...Option) (*Scanner, error)` with `WithTimeout`, `WithDNSResolver`, `WithCustomResolver`, `WithReputationChecks`, `WithConcurrency`, `WithCache`, `WithStorage`, `WithProviders`, `WithDNSSEC`
- [x] `CheckEmail`, `CheckDomain`, `CheckIP`, `CheckSPF`, `CheckDKIM`, `CheckDMARC`, `CheckMX`, `CheckReputation`, `AnalyzeDomain`, `AnalyzeEmail`, `Close`
- [x] Thread-safe scanner verified with `-race` and example in `examples/basic`

### 1.10 CLI Application (`cmd/cli/`)
- [x] Cobra CLI with `email`, `domain`, `ip`, `report` commands
- [x] Output formats: `--format text|json|yaml|csv`
- [x] `--timeout`, `--dns-resolver`, `--config` (YAML), `MAILSENTINEL_*` env vars, `--fail-on-risk` exit codes
- [x] Unit tests for CLI commands and formats

### 1.11 Milestone 1 Testing & Verification
- [x] All unit tests pass
- [x] `go vet ./...` clean
- [ ] `golangci-lint run` clean (pending local `golangci-lint` install)
- [x] `go test -race ./...` clean
- [x] Fuzz tests run without crashes
- [x] Library example program compiles
- [x] CLI builds and passes command tests
- [x] No TODO-based core functionality remains

---

## Milestone 2: Reputation Engine & Threat Intelligence

**Goal:** Domain reputation scoring, disposable email detection with bundled datasets, RDAP integration, IP reputation, and the explainable scoring engine.

### 2.1 Disposable Email Detection (`internal/email/disposable/`)
- [ ] Bundled disposable domain dataset (community-maintained, credited)
- [ ] In-memory hashset lookup
- [ ] Wildcard subdomain matching
- [ ] Dataset update mechanism
- [ ] Interface for external disposable-check providers
- [ ] Unit tests

### 2.2 Domain Reputation Intelligence (`internal/domain/`)
- [ ] Full DNS record collection (A, AAAA, MX, NS, TXT, CAA, SOA)
- [ ] Nameserver analysis (diversity, known providers)
- [ ] MX infrastructure analysis (hosting provider, diversity)
- [ ] DNS consistency checks
- [ ] DNSSEC validation status
- [ ] Domain age estimation (via RDAP, with caveats about reliability)
- [ ] Suspicious domain indicators:
  - Very new registration
  - Single nameserver
  - No MX records
  - Unusual TLD
  - Random-looking domain name
- [ ] Known disposable domain matching
- [ ] Domain similarity detection (Levenshtein against popular domains)
- [ ] Newly registered domain risk indicators
- [ ] Unit tests

### 2.3 RDAP Integration (`adapters/rdap/`)
- [ ] RDAP bootstrap (IANA RDAP bootstrap file)
- [ ] Domain RDAP lookup
- [ ] Registration date extraction
- [ ] Registrar information
- [ ] Domain status codes
- [ ] Nameserver information from RDAP
- [ ] IP RDAP lookup (ASN, network info)
- [ ] Caching of RDAP responses
- [ ] Rate limiting
- [ ] Graceful degradation when RDAP unavailable
- [ ] Unit tests with mock RDAP server

### 2.4 IP Reputation Intelligence (`internal/ip/`)
- [ ] IPv4 and IPv6 support
- [ ] Reverse DNS (PTR) lookup
- [ ] Forward-confirmed rDNS (FCrDNS) verification
- [ ] ASN lookup via RDAP
- [ ] Hosting provider identification heuristics
- [ ] Country/network metadata (via RDAP)
- [ ] DNS-based blacklist (DNSBL) lookups:
  - Configurable DNSBL list
  - Bundled default list (Spamhaus ZEN, Barracuda, etc.)
  - Concurrent lookups
  - Result interpretation (listed/not-listed, return codes)
  - Rate limiting per DNSBL
- [ ] Spam reputation indicators
- [ ] Abuse reputation indicators
- [ ] Provider attribution (which DNSBL reported what)
- [ ] Clear distinction: listed ≠ confirmed malicious
- [ ] Unit tests

### 2.5 Threat Intelligence Provider Architecture (`adapters/reputation/`)
- [ ] Provider interface definition
- [ ] Provider registry
- [ ] API key management (per-provider)
- [ ] Per-provider rate limiting
- [ ] Per-provider caching
- [ ] Provider health monitoring (circuit breaker)
- [ ] Graceful degradation
- [ ] Retry with exponential backoff
- [ ] Timeout per provider
- [ ] Provider attribution in results
- [ ] Data freshness tracking
- [ ] Stub implementations for:
  - AbuseIPDB
  - VirusTotal
  - Google Safe Browsing
  - Spamhaus (documented access requirements)
  - URLhaus
  - OpenPhish
- [ ] Unit tests with mock providers

### 2.6 Scoring Engine (`internal/scoring/`)
- [ ] Score calculation for each category:
  - Email address quality (0–100)
  - Domain security (0–100)
  - Sender IP reputation (0–100)
  - Email authentication (0–100)
  - Threat intelligence (0–100)
  - Overall assessment (0–100, weighted composite)
- [ ] Configurable weights per category
- [ ] Confidence level per score (based on data availability)
- [ ] Evidence-based score adjustments (each finding maps to score impact)
- [ ] Missing-data handling (don't penalize, reduce confidence)
- [ ] Provider reliability weighting
- [ ] Severity mapping (critical, high, medium, low, info)
- [ ] Score explanation (human-readable breakdown)
- [ ] Historical score comparison (when storage available)
- [ ] Unit tests with known scenarios

### 2.7 Update Library API
- [ ] `scanner.CheckReputation(ctx, target) (*ReputationResult, error)`
- [ ] `scanner.AnalyzeDomain(ctx, domain) (*DomainAnalysis, error)` — comprehensive analysis
- [ ] `scanner.AnalyzeEmail(ctx, email) (*EmailAnalysis, error)` — comprehensive analysis
- [ ] Update `EmailCheckResult` with reputation and scoring
- [ ] Update `DomainCheckResult` with reputation and scoring
- [ ] Update `IPCheckResult` with reputation and scoring

### 2.8 Update CLI
- [ ] `mailsentinel domain analyze <domain>` — full domain analysis with scores
- [ ] `mailsentinel ip reputation <ip>` — IP reputation check
- [ ] `mailsentinel report <domain> --format json` — full report
- [ ] Score display in human-readable output (color-coded)
- [ ] Provider status in output

### 2.9 Milestone 2 Testing & Verification
- [ ] All unit tests pass (including new modules)
- [ ] Integration tests with mock providers
- [ ] Scoring engine produces expected results for known scenarios
- [ ] `go test -race ./...` clean
- [ ] Library example updated and working
- [ ] CLI produces correct output for real domains

---

## Milestone 3: REST API & Database

**Goal:** PostgreSQL persistence, user/org management, API key auth, JWT sessions, rate limiting, and a complete REST API.

### 3.1 Configuration (`internal/config/`)
- [ ] YAML configuration file support
- [ ] Environment variable overrides (`MAILSENTINEL_*`)
- [ ] Configuration validation
- [ ] Sensible defaults
- [ ] Config for: database, Redis, API server, DNS, providers, scoring weights, rate limits, security

### 3.2 Database Layer (`internal/storage/postgres/`)
- [ ] PostgreSQL connection pool (pgx)
- [ ] Migration system (golang-migrate or goose)
- [ ] All migrations (see Section 11 of requirements):
  - `users` — id, email, password_hash, name, role, status, created_at, updated_at
  - `organizations` — id, name, slug, plan, settings, created_at
  - `organization_members` — user_id, org_id, role, joined_at
  - `api_keys` — id, org_id, key_hash, name, permissions, rate_limit, last_used, expires_at, created_at
  - `domains` — id, org_id, domain, status, last_checked, created_at
  - `domain_assets` — id, domain_id, type, data (JSONB), discovered_at
  - `email_checks` — id, org_id, email_hash, domain, result (JSONB), score, created_at
  - `domain_checks` — id, org_id, domain, result (JSONB), score, created_at
  - `ip_checks` — id, org_id, ip, result (JSONB), score, created_at
  - `dns_snapshots` — id, domain_id, records (JSONB), captured_at
  - `authentication_records` — id, domain_id, type (spf/dkim/dmarc/bimi/mta-sts), record, analysis (JSONB), captured_at
  - `reputation_findings` — id, domain_id, ip, category, severity, evidence, provider, found_at, resolved_at
  - `threat_intelligence` — id, target, type, provider, data (JSONB), confidence, fetched_at, expires_at
  - `monitoring_jobs` — id, org_id, domain_id, interval, checks, status, last_run, next_run
  - `monitoring_events` — id, job_id, event_type, old_value, new_value, detected_at
  - `alerts` — id, org_id, event_id, channel_id, severity, message, status, sent_at
  - `alert_channels` — id, org_id, type (email/webhook/slack), config (JSONB), enabled
  - `provider_configs` — id, org_id, provider, api_key_encrypted, settings (JSONB), enabled
  - `audit_logs` — id, org_id, user_id, action, resource_type, resource_id, details (JSONB), ip, created_at
  - `dmarc_reports` — id, org_id, domain_id, reporter, report_id, date_range_begin, date_range_end, xml_data, parsed_at
  - `dmarc_report_records` — id, report_id, source_ip, count, spf_result, dkim_result, disposition, header_from, envelope_from
- [ ] Indexes for all query patterns
- [ ] Foreign keys with appropriate ON DELETE behavior
- [ ] Retention policy support (configurable data expiry)
- [ ] Repository pattern for each entity
- [ ] Unit tests with testcontainers or embedded Postgres

### 3.3 Redis Integration (`adapters/cache/redis/`)
- [ ] Redis connection pool
- [ ] Cache interface implementation
- [ ] TTL-based caching
- [ ] Rate limit counters
- [ ] Session storage
- [ ] Health check
- [ ] Unit tests

### 3.4 Authentication & Authorization (`internal/auth/`)
- [ ] User registration (Argon2id password hashing)
- [ ] User login (JWT token issuance)
- [ ] JWT validation middleware
- [ ] API key authentication middleware
- [ ] API key generation (hashed at rest with SHA-256)
- [ ] Organization management
- [ ] Organization membership
- [ ] RBAC roles: owner, admin, member, viewer
- [ ] Permission checks
- [ ] Session management
- [ ] Password reset flow
- [ ] Audit logging for all auth events
- [ ] Unit tests

### 3.5 REST API (`internal/api/`)
- [ ] Chi router setup
- [ ] API versioning (`/api/v1/`)
- [ ] Middleware stack:
  - Request ID generation
  - Structured logging (slog)
  - Panic recovery
  - CORS
  - Rate limiting (per API key, per IP)
  - Authentication (JWT + API key)
  - Request size limits
  - Timeout
- [ ] Endpoints:
  - `POST /api/v1/email/check` — email intelligence check
  - `POST /api/v1/domain/analyze` — full domain analysis
  - `POST /api/v1/domain/reputation` — domain reputation
  - `POST /api/v1/domain/authentication` — SPF/DKIM/DMARC analysis
  - `POST /api/v1/ip/reputation` — IP reputation
  - `GET /api/v1/results/{id}` — retrieve check result
  - `GET /api/v1/domains` — list monitored domains
  - `POST /api/v1/domains` — add domain
  - `DELETE /api/v1/domains/{id}` — remove domain
  - `GET /api/v1/domains/{id}/history` — domain check history
  - `GET /api/v1/domains/{id}/findings` — domain findings
  - `POST /api/v1/domains/{id}/monitor` — enable monitoring
  - `GET /api/v1/dashboard/overview` — dashboard data
  - `GET /api/v1/health` — health check
  - `GET /api/v1/ready` — readiness check
- [ ] Request validation
- [ ] Consistent error responses (`{"error": {"code": "...", "message": "...", "request_id": "..."}}`)
- [ ] Pagination (`?page=&per_page=` with `Link` headers)
- [ ] OpenAPI 3.1 specification (`docs/openapi.yaml`)
- [ ] Idempotency keys for POST endpoints
- [ ] SSRF protection (block private IPs in outbound requests)
- [ ] Unit tests
- [ ] HTTP handler tests

### 3.6 Structured Logging & Observability
- [ ] slog-based structured logging throughout
- [ ] Log levels: debug, info, warn, error
- [ ] Request/response logging (redacted)
- [ ] Prometheus metrics endpoint (`/metrics`)
- [ ] Key metrics: request count, latency, error rate, provider latency, check counts
- [ ] OpenTelemetry trace context propagation
- [ ] Health/readiness probes

### 3.7 API Server Binary (`cmd/api/`)
- [ ] Server startup with graceful shutdown
- [ ] Configuration loading
- [ ] Database connection and migration
- [ ] Redis connection
- [ ] Scanner initialization
- [ ] Signal handling (SIGINT, SIGTERM)
- [ ] PID file (optional)

### 3.8 Milestone 3 Testing & Verification
- [ ] All API endpoints tested with httptest
- [ ] Database migrations run forward and backward cleanly
- [ ] Auth flow tested end-to-end
- [ ] Rate limiting verified
- [ ] API key auth verified
- [ ] JWT auth verified
- [ ] Error responses consistent
- [ ] `go test -race ./...` clean

---

## Milestone 4: Web UI

**Goal:** A complete, responsive, dark-themed cybersecurity SaaS UI with HTMX interactions — all connected to real backend functionality.

### 4.1 Template Engine & Layout (`web/`)
- [ ] Go HTML template setup with template inheritance
- [ ] Base layout with:
  - Sidebar navigation
  - Top bar (user menu, org selector)
  - Content area
  - Toast notifications
- [ ] Tailwind CSS integration (via CDN or build)
- [ ] Dark theme implementation
- [ ] Responsive breakpoints (desktop, tablet, mobile)
- [ ] HTMX integration
- [ ] Chart.js integration
- [ ] Static asset serving
- [ ] CSRF token middleware
- [ ] Secure HTTP headers middleware

### 4.2 Authentication Pages
- [ ] Login page
- [ ] Registration page
- [ ] Password reset page
- [ ] Session management
- [ ] Redirect after login

### 4.3 Dashboard Page (`/dashboard`)
- [ ] Overall security health score (gauge chart)
- [ ] Email reputation overview (recent checks summary)
- [ ] Domain monitoring summary (monitored domains count, status)
- [ ] Recent findings (table with severity, domain, finding, time)
- [ ] Threat trends (line chart, last 30 days)
- [ ] Domain health distribution (pie/donut chart)
- [ ] Empty states when no data
- [ ] HTMX partial updates
- [ ] Loading states

### 4.4 Email Checker Page (`/email`)
- [ ] Email input form with HTMX submission
- [ ] Real-time validation feedback
- [ ] Results display:
  - Syntax validation result
  - Disposable detection
  - Role-based detection
  - Free provider detection
  - Domain analysis summary
  - MX records table
  - Reputation score (gauge)
  - Authentication overview (SPF/DKIM/DMARC badges)
  - Findings list with severity
  - Recommendations
- [ ] Loading spinner during check
- [ ] Error states
- [ ] Score breakdown visualization

### 4.5 Domain Intelligence Page (`/domain`)
- [ ] Domain search/lookup form
- [ ] Tabbed results:
  - **Overview** — domain info, age, registrar, score
  - **DNS Records** — A, AAAA, MX, NS, TXT, CAA, SOA (tabular)
  - **RDAP** — registration info, status codes
  - **Authentication** — SPF analysis, DKIM analysis, DMARC analysis (expandable sections)
  - **Reputation** — score, findings, threat intel
  - **Recommendations** — actionable items with severity
- [ ] HTMX tab switching
- [ ] SPF tree visualization
- [ ] DMARC policy visualization
- [ ] Score gauges

### 4.6 IP Intelligence Page (`/ip`)
- [ ] IP input form
- [ ] Results:
  - Reverse DNS
  - ASN information
  - Network/hosting provider
  - Country (if available)
  - Reputation score
  - DNSBL results (table with provider, status, return code)
  - Findings with severity
- [ ] Loading and error states

### 4.7 Monitoring Page (`/monitoring`)
- [ ] Monitored domains list (table with status, last check, score)
- [ ] Add domain form
- [ ] Remove domain action
- [ ] Configure monitoring schedule
- [ ] DNS change history timeline
- [ ] Reputation change log
- [ ] Alert history table
- [ ] HTMX inline actions

### 4.8 DMARC Analytics Page (`/dmarc`)
- [ ] Report upload form (XML)
- [ ] Parsed report display:
  - Sending IP table with authentication results
  - Pass/fail bar charts
  - Unauthorized sender detection highlights
  - IP geolocation info (when available)
- [ ] Historical reports list
- [ ] Chart.js visualizations

### 4.9 Threat Intelligence Page (`/threats`)
- [ ] Suspicious domains list
- [ ] Lookalike domain generator (input domain → variations)
- [ ] IP reputation lookup
- [ ] Provider intelligence status (which providers active, last update)

### 4.10 Settings Pages (`/settings`)
- [ ] API Keys management (create, revoke, list)
- [ ] Organization settings
- [ ] User management (invite, roles, remove)
- [ ] Provider integrations (API key entry, enable/disable)
- [ ] Notification channels (email, webhook configuration)
- [ ] Data retention settings
- [ ] Account settings (password change, profile)

### 4.11 UI Polish
- [ ] Consistent component library (buttons, cards, tables, badges, modals, alerts)
- [ ] Color-coded severity (critical=red, high=orange, medium=yellow, low=blue, info=gray)
- [ ] Score color coding (0-30=red, 31-60=yellow, 61-80=light-green, 81-100=green)
- [ ] Accessible color contrast (WCAG AA)
- [ ] Keyboard navigation
- [ ] Mobile hamburger menu
- [ ] Toast notification system
- [ ] Confirmation dialogs for destructive actions
- [ ] Copy-to-clipboard for API keys, records
- [ ] Favicon and meta tags

### 4.12 Milestone 4 Testing & Verification
- [ ] All pages render without errors
- [ ] HTMX interactions work correctly
- [ ] Forms submit and display results
- [ ] Responsive layout verified at desktop/tablet/mobile widths
- [ ] No broken links or static placeholders
- [ ] All pages connected to real backend data
- [ ] CSRF protection verified
- [ ] XSS prevention verified

---

## Milestone 5: Monitoring, DMARC Analytics & Alerts

**Goal:** Background monitoring, DNS change detection, DMARC aggregate report parsing, alerting, and historical intelligence.

### 5.1 Background Worker (`cmd/worker/`)
- [ ] Worker binary with job processing
- [ ] NATS or pluggable job queue integration
- [ ] Job types: monitoring check, DNS snapshot, reputation update
- [ ] Graceful shutdown
- [ ] Concurrency control
- [ ] Health endpoint

### 5.2 Monitoring Engine (`internal/monitoring/`)
- [ ] Scheduled domain checks
- [ ] DNS snapshot capture and comparison
- [ ] SPF/DKIM/DMARC change detection
- [ ] MX change detection
- [ ] Nameserver change detection
- [ ] SSL certificate change monitoring
- [ ] New finding detection
- [ ] Score change tracking
- [ ] Configurable check intervals

### 5.3 DMARC Report Analyzer (`internal/dmarc/`)
- [ ] RFC 7489 compliant XML parsing
- [ ] Safe XML parsing (no external entity expansion, size limits)
- [ ] Gzip/zip compressed report handling
- [ ] Report metadata extraction
- [ ] Sending IP enumeration
- [ ] SPF/DKIM alignment analysis
- [ ] Unauthorized sender identification
- [ ] Infrastructure visualization data
- [ ] Remediation suggestions
- [ ] Storage and retrieval
- [ ] Fuzz test for XML parser

### 5.4 Alert System (`internal/notifications/`)
- [ ] Alert rule engine
- [ ] Alert channels:
  - Email notifications
  - Webhook (configurable URL, headers, payload)
  - Slack webhook
- [ ] Alert deduplication
- [ ] Alert severity levels
- [ ] Alert history
- [ ] Alert acknowledgment
- [ ] Channel health monitoring

### 5.5 Lookalike Domain Detection (`internal/intelligence/lookalike/`)
- [ ] Typo generation algorithms:
  - Character omission
  - Character duplication
  - Character transposition
  - Adjacent key substitution
  - Homoglyph substitution (Latin/Cyrillic, etc.)
  - TLD variation
  - Hyphen manipulation
  - Vowel substitution
- [ ] Domain similarity scoring
- [ ] DNS existence checks for generated variants
- [ ] Suspicious registration indicators
- [ ] Brand impersonation findings

### 5.6 Historical Intelligence
- [ ] Domain reputation history API
- [ ] Score trend data for charts
- [ ] DNS record change timeline
- [ ] Authentication configuration history
- [ ] Finding lifecycle tracking (found → active → resolved)

### 5.7 Update API & UI
- [ ] Monitoring API endpoints (start, stop, configure, history)
- [ ] DMARC report upload endpoint
- [ ] DMARC analytics API
- [ ] Alert configuration endpoints
- [ ] Dashboard trend data endpoints
- [ ] Update monitoring UI with real data
- [ ] Update DMARC analytics UI with real data
- [ ] Update dashboard charts with historical data

### 5.8 Milestone 5 Testing & Verification
- [ ] Monitoring jobs execute on schedule
- [ ] DNS change detection works correctly
- [ ] DMARC XML parsing handles valid and malformed inputs
- [ ] Alerts fire correctly for configured conditions
- [ ] Historical data accumulates and displays in charts
- [ ] Worker processes jobs reliably
- [ ] `go test -race ./...` clean

---

## Milestone 6: Deployment, Security Hardening & Production Readiness

**Goal:** Docker/K8s deployment, CI/CD, security hardening, integration tests, and production documentation.

### 6.1 Docker (`deployments/docker/`)
- [ ] Multi-stage Dockerfile (builder + minimal runtime)
- [ ] Non-root container execution
- [ ] Health check in Dockerfile
- [ ] `.dockerignore`
- [ ] `docker-compose.yml`:
  - API server
  - Worker
  - PostgreSQL (with initialization)
  - Redis
  - NATS (optional)
  - Volume mounts for data persistence
  - Network configuration
  - Health checks
- [ ] `docker-compose.dev.yml` for development (hot reload, debug)
- [ ] Database initialization scripts

### 6.2 Kubernetes (`deployments/kubernetes/`)
- [ ] Namespace manifest
- [ ] Deployment manifests (API, Worker)
- [ ] Service manifests
- [ ] ConfigMap for configuration
- [ ] Secret manifests (template)
- [ ] Ingress manifest
- [ ] PersistentVolumeClaim for PostgreSQL
- [ ] HorizontalPodAutoscaler
- [ ] NetworkPolicy
- [ ] ServiceMonitor (Prometheus)
- [ ] Resource limits and requests

### 6.3 Terraform (`deployments/terraform/`)
- [ ] Example Terraform module for cloud deployment
- [ ] Variables documentation
- [ ] Output documentation

### 6.4 Security Hardening
- [ ] Security headers review and hardening
- [ ] CSP (Content Security Policy) header
- [ ] HSTS header
- [ ] X-Frame-Options
- [ ] X-Content-Type-Options
- [ ] Referrer-Policy
- [ ] Permissions-Policy
- [ ] Rate limiting tuning
- [ ] Request size limits enforcement
- [ ] DNS rebinding protection
- [ ] SSRF protection verification
- [ ] Input validation audit
- [ ] SQL injection prevention audit (parameterized queries only)
- [ ] XSS prevention audit
- [ ] CSRF protection verification
- [ ] Safe XML parsing verification (no XXE)
- [ ] Dependency vulnerability scan (`govulncheck`)
- [ ] Secret management documentation

### 6.5 CI/CD (`scripts/`, `.github/workflows/` or equivalent)
- [ ] CI pipeline:
  - `go vet`
  - `golangci-lint`
  - `go test -race ./...`
  - `go build ./...`
  - `govulncheck ./...`
  - Fuzz test execution
  - Docker build
- [ ] CD pipeline documentation
- [ ] Release process documentation
- [ ] Version tagging

### 6.6 Integration Tests (`tests/`)
- [ ] API integration tests (full stack with test database)
- [ ] DNS resolver integration tests (against real DNS, skippable)
- [ ] Provider integration tests (with mocks)
- [ ] Database migration tests
- [ ] Concurrency tests
- [ ] End-to-end UI tests (basic flow verification)
- [ ] Security tests:
  - Auth bypass attempts
  - CSRF token validation
  - Rate limit enforcement
  - Input validation edge cases

### 6.7 Production Documentation (`docs/`)
- [ ] Comprehensive `README.md`
- [ ] `docs/installation.md`
- [ ] `docs/quickstart.md`
- [ ] `docs/library-guide.md`
- [ ] `docs/cli-reference.md`
- [ ] `docs/api-reference.md`
- [ ] `docs/openapi.yaml` (finalized)
- [ ] `docs/architecture.md`
- [ ] `docs/database.md`
- [ ] `docs/security.md`
- [ ] `docs/providers.md`
- [ ] `docs/configuration.md`
- [ ] `docs/deployment.md`
- [ ] `docs/backup-restore.md`
- [ ] `docs/contributing.md`
- [ ] `examples/` with working programs
- [ ] `CHANGELOG.md`
- [ ] `LICENSE`

### 6.8 Final Verification
- [ ] All tests pass
- [ ] Docker Compose stack starts and serves traffic
- [ ] Library works standalone without database
- [ ] CLI works in offline and API mode
- [ ] API serves all documented endpoints
- [ ] UI pages all functional
- [ ] Documentation complete and accurate
- [ ] No TODO-based core functionality
- [ ] No placeholder methods
- [ ] No fake scan results
- [ ] No nonfunctional UI interactions
- [ ] Security audit checklist complete

---

## Risk Register

| Risk | Impact | Mitigation |
|------|--------|------------|
| External API providers unavailable during development | Medium | Build with mock providers first; real integrations are optional adapters |
| RDAP server rate limiting/blocking | Medium | Cache aggressively; implement circuit breakers; degrade gracefully |
| DNS resolution reliability in CI | Low | Mock DNS resolver for unit tests; real DNS in integration tests (skippable) |
| Scope creep in UI complexity | High | Ship functional pages first; polish iteratively |
| Database migration complexity | Medium | Test migrations forward and backward; use versioned migrations |
| Template rendering performance | Low | Cache compiled templates; use partial rendering with HTMX |

---

## Non-Goals (Explicit Exclusions)

- **No SMTP mailbox verification**: We do not connect to SMTP servers to verify mailbox existence.
- **No DKIM selector brute-forcing**: Selectors must be user-supplied.
- **No credential database scraping**: We integrate only with legitimate breach-notification APIs.
- **No arbitrary infrastructure scanning**: All probes are scoped, rate-limited, and authorized.
- **No email sending**: MailSentinel does not send test emails.
- **No real-time email filtering**: This is an intelligence platform, not a mail gateway.

---

## Definition of Done

A milestone is complete when:
1. All listed tasks have actual source files committed.
2. All functionality is implemented (not stubbed/TODO).
3. All tests pass (`go test -race ./...`).
4. Code passes linting (`golangci-lint run`).
5. Documentation is updated.
6. The feature can be demonstrated end-to-end.
