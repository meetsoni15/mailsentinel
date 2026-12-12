# MailSentinel — Global Project Rules & Conventions

## Purpose

This document defines the authoritative rules, conventions, and guardrails for the MailSentinel project. All code, documentation, and configuration must conform to these rules. When in doubt, this document takes precedence.

---

## 1. Project Identity

- **Name**: MailSentinel
- **Tagline**: Advanced Email Reputation & Security Intelligence Platform
- **Module path**: `github.com/meetsoni15/mailsentinel`
- **Minimum Go version**: 1.23
- **License**: Apache 2.0 (recommended) or BSL 1.1

---

## 2. Architectural Invariants

These rules may NOT be violated under any circumstances:

### 2.1 Library Independence
The standalone Go library (`pkg/mailsentinel/`) MUST work without:
- PostgreSQL or any database
- Redis or any cache service
- NATS or any message queue
- Network access to external APIs (for basic checks)
- The web server, API server, or worker

The library accepts optional interfaces (`StorageBackend`, `CacheBackend`, `ReputationProvider`) for enhanced functionality but functions fully without them.

### 2.2 No Intrusive Probing
MailSentinel MUST NOT:
- Connect to SMTP servers to verify mailbox existence
- Brute-force or enumerate DKIM selectors
- Send emails to test addresses
- Scan infrastructure without explicit authorization
- Scrape credential databases or dark web sources
- Follow URL redirects to private IP ranges (SSRF protection)

### 2.3 Honest Reporting
MailSentinel MUST:
- Never claim an email address exists or that delivery will succeed
- Never fabricate intelligence when a provider is unavailable
- Never present heuristic estimates as confirmed facts
- Never interpret a single DNSBL listing as proof of malicious activity
- Never penalize a domain because a data source is unavailable
- Always include evidence, confidence, limitations, and timestamps in findings
- Always attribute intelligence to its source provider
- Always distinguish between "observed risk indicators" and "confirmed threats"

### 2.4 Package Dependency Rules
```
Allowed:
  pkg/mailsentinel → internal/*
  pkg/mailsentinel → adapters/* (interfaces only)
  cmd/*            → pkg/mailsentinel
  cmd/*            → internal/*
  internal/api     → pkg/mailsentinel
  internal/api     → internal/*
  web handlers     → internal/api

Forbidden:
  pkg/mailsentinel → cmd/*
  pkg/mailsentinel → internal/api
  pkg/mailsentinel → internal/storage/postgres (concrete impl)
  pkg/mailsentinel → internal/auth
  internal/*       → cmd/*
  adapters/*       → internal/*
  adapters/*       → cmd/*
```

---

## 3. Code Style & Quality

### 3.1 Formatting
- All Go code MUST be formatted with `gofmt`
- Imports MUST be organized with `goimports` (stdlib, external, internal)
- Maximum line length: 120 characters (soft guideline)

### 3.2 Naming
| Element | Convention | Example |
|---------|-----------|---------|
| Packages | Lowercase, single word preferred | `email`, `dns`, `scoring` |
| Exported types | PascalCase | `EmailCheckResult`, `Scanner` |
| Unexported types | camelCase | `dnsCache`, `spfParser` |
| Interfaces (single method) | Method + "er" | `Resolver`, `Provider` |
| Interfaces (multi method) | Descriptive noun | `StorageBackend`, `CacheBackend` |
| Constants | PascalCase (exported) | `MaxDNSLookups`, `DefaultTimeout` |
| Test functions | `Test` + descriptive name | `TestEmailValidation_InvalidSyntax` |
| Test files | `*_test.go` | `scanner_test.go` |
| Migration files | `NNNN_description.up.sql` / `.down.sql` | `0001_initial_schema.up.sql` |

### 3.3 Banned Patterns
- ❌ `init()` functions (except for driver registration in adapters)
- ❌ Global mutable variables
- ❌ `panic()` in library code (return errors instead)
- ❌ `log.Fatal()` in library code (only allowed in `cmd/` entry points)
- ❌ `fmt.Println` / `fmt.Printf` for logging (use `slog`)
- ❌ `interface{}` / `any` without type assertion safety
- ❌ String concatenation for SQL queries
- ❌ Bare `go` routines without error handling and lifecycle management
- ❌ `time.Sleep` in production code (use tickers, timers, or channels)
- ❌ `utils`, `helpers`, `common`, `misc` package names

### 3.4 Required Patterns
- ✅ `context.Context` as first parameter on all public methods
- ✅ Functional options for public API configuration
- ✅ Interface-based dependency injection
- ✅ Table-driven tests
- ✅ Error wrapping with `fmt.Errorf("context: %w", err)`
- ✅ Structured logging with `log/slog`
- ✅ Graceful shutdown with signal handling in `cmd/` binaries
- ✅ `defer` for resource cleanup

---

## 4. Error Handling

### 4.1 Error Types
Define sentinel errors and typed errors in `pkg/mailsentinel/errors.go`:

```go
var (
    ErrInvalidEmail   = errors.New("mailsentinel: invalid email address")
    ErrInvalidDomain  = errors.New("mailsentinel: invalid domain")
    ErrDNSTimeout     = errors.New("mailsentinel: DNS lookup timed out")
    ErrProviderError  = errors.New("mailsentinel: provider error")
    ErrRateLimited    = errors.New("mailsentinel: rate limited")
    ErrUnauthorized   = errors.New("mailsentinel: unauthorized")
)
```

### 4.2 Error Wrapping
Always provide context when wrapping:
```go
// Good
return fmt.Errorf("checking SPF for %s: %w", domain, err)

// Bad
return err
```

### 4.3 API Error Responses
All API errors MUST use this format:
```json
{
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Invalid email address format",
    "details": [
      {"field": "email", "reason": "missing @ symbol"}
    ],
    "request_id": "req_abc123"
  }
}
```

---

## 5. Security Standards

### 5.1 Authentication
- Passwords: Argon2id with these minimum parameters:
  - Memory: 64 MB
  - Iterations: 3
  - Parallelism: 4
  - Salt: 16 bytes (crypto/rand)
  - Key length: 32 bytes
- API keys: Generated with `crypto/rand`, 32 bytes, base64url-encoded
- API key storage: SHA-256 hash only (never store plaintext)
- JWT: RS256 or EdDSA, short-lived access tokens (15 min), longer refresh tokens (7 days)

### 5.2 HTTP Security Headers
Every response MUST include:
```
Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data:; font-src 'self' https://cdn.jsdelivr.net; connect-src 'self'
Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
X-XSS-Protection: 0
```

### 5.3 Input Validation
- Maximum request body: 1 MB (configurable)
- Maximum email length: 254 characters (RFC 5321)
- Maximum domain length: 253 characters
- Sanitize all user inputs before processing
- Validate all URL parameters and query strings
- Reject requests with unknown Content-Type

### 5.4 Rate Limiting
Default rate limits (configurable):
| Endpoint Type | Limit |
|--------------|-------|
| Authentication | 5/min per IP |
| Email checks | 60/min per API key |
| Domain analysis | 30/min per API key |
| IP reputation | 30/min per API key |
| Dashboard | 120/min per session |
| Health check | Unlimited |

### 5.5 SSRF Protection
Before making any outbound HTTP request:
- Resolve the hostname
- Check if the IP is in private ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8, ::1, fc00::/7, fe80::/10)
- Block requests to metadata endpoints (169.254.169.254)
- Limit redirects to 3 hops maximum
- Re-check IP on each redirect

### 5.6 Data Privacy
- Do NOT store checked email addresses by default
- When optional history is enabled, hash email addresses with HMAC
- Redact email local parts in logs (show `u***@domain.com`)
- Provide data deletion API
- Configurable retention periods per data type
- No tracking or analytics of user queries without consent

---

## 6. Database Conventions

### 6.1 Migrations
- Sequential numbering: `0001_`, `0002_`, etc.
- Every UP migration has a corresponding DOWN migration
- Migrations are idempotent where possible
- Never modify a deployed migration — create a new one
- Test migrations in both directions

### 6.2 Schema Rules
- Primary keys: UUID v7 (time-sortable) stored as `uuid` type
- Timestamps: `timestamptz` (with timezone), never `timestamp`
- All tables have `created_at` (set by default)
- Mutable tables have `updated_at` (with trigger)
- Soft delete with `deleted_at` where appropriate
- JSONB for extensible provider results; normalized columns for queryable fields
- Foreign keys with appropriate ON DELETE (CASCADE for child data, RESTRICT for references)
- Indexes on all foreign keys and common query patterns
- Partial indexes where appropriate (e.g., `WHERE deleted_at IS NULL`)

### 6.3 Query Rules
- Always use parameterized queries (pgx `$1, $2` syntax)
- Never concatenate user input into queries
- Use `SELECT ... FOR UPDATE` for concurrent modifications
- Use transactions for multi-statement operations
- Set statement timeouts

---

## 7. API Conventions

### 7.1 Versioning
- URL-based: `/api/v1/`, `/api/v2/`
- No breaking changes within a version
- Deprecation notices before removal

### 7.2 Request/Response
- Content-Type: `application/json`
- Dates: ISO 8601 with timezone (`2024-01-15T10:30:00Z`)
- Pagination: `?page=1&per_page=20` with `X-Total-Count` header and `Link` header
- Sorting: `?sort=created_at&order=desc`
- Filtering: `?status=active&severity=high`

### 7.3 HTTP Status Codes
| Code | Usage |
|------|-------|
| 200 | Successful GET, PUT, PATCH |
| 201 | Successful POST (resource created) |
| 204 | Successful DELETE |
| 400 | Validation error, malformed request |
| 401 | Missing or invalid authentication |
| 403 | Authenticated but insufficient permissions |
| 404 | Resource not found |
| 409 | Conflict (duplicate resource) |
| 422 | Semantically invalid request |
| 429 | Rate limited |
| 500 | Internal server error |

### 7.4 Request IDs
- Generate UUID v4 for each request
- Return in `X-Request-ID` header
- Include in all log entries for the request
- Include in error responses
- Accept client-provided `X-Request-ID` (validate format)

---

## 8. Logging Standards

### 8.1 Log Levels
| Level | Usage |
|-------|-------|
| DEBUG | Detailed diagnostic info (DNS lookups, cache hits/misses) |
| INFO | Normal operations (server start, check completed, provider queried) |
| WARN | Recoverable issues (provider timeout, rate limit approaching, deprecated feature used) |
| ERROR | Failures requiring attention (database error, provider failure, auth failure) |

### 8.2 Required Fields
Every log entry MUST include:
- `timestamp` (ISO 8601)
- `level`
- `msg`
- `request_id` (when in request context)
- `component` (package/module name)

### 8.3 Sensitive Data
- NEVER log: passwords, API keys, full email addresses, JWT tokens, session tokens
- Redact emails: `u***@domain.com`
- Log API key prefix only: `ms_abc...`
- Mask IPs in debug mode if configured

---

## 9. Testing Standards

### 9.1 Test Organization
```
package_test.go          → Black-box tests (test public API)
package_internal_test.go → White-box tests (test internals)
testdata/                → Test fixtures (DNS records, SPF records, etc.)
```

### 9.2 Test Naming
```go
func TestFunctionName_Scenario_ExpectedBehavior(t *testing.T) { ... }
// Example:
func TestCheckEmail_InvalidSyntax_ReturnsError(t *testing.T) { ... }
func TestSPFParser_ExceedsLookupLimit_WarnsUser(t *testing.T) { ... }
```

### 9.3 Mock Interfaces
Create mocks for all external dependencies:
```go
type MockDNSResolver struct { ... }
type MockStorageBackend struct { ... }
type MockCacheBackend struct { ... }
type MockReputationProvider struct { ... }
```

### 9.4 Test Data
- Use realistic but non-production test data
- Use `example.com`, `example.org` (RFC 2606 reserved)
- Use `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` (RFC 5737 test ranges)
- Use `2001:db8::/32` (RFC 3849 test IPv6)
- Never use real user email addresses in tests

---

## 10. Documentation Standards

### 10.1 Code Documentation
- Every exported type, function, and method MUST have a godoc comment
- Package-level documentation in `doc.go`
- Example functions for public API methods (`Example_*`)

### 10.2 File Documentation
- Every significant file should have a header comment explaining its purpose
- Complex algorithms should have inline comments explaining the approach

### 10.3 Markdown Documentation
- One document per topic in `docs/`
- Use consistent heading hierarchy
- Include code examples where applicable
- Keep up-to-date with implementation

---

## 11. Dependency Management

### 11.1 Rules
- Prefer Go standard library
- Pin all dependency versions in `go.mod`
- Review licenses before adding dependencies (Apache 2.0, MIT, BSD preferred)
- No CGO dependencies unless absolutely necessary
- Run `govulncheck` regularly
- Document why each dependency exists

### 11.2 Approved Dependencies
| Dependency | Purpose | License |
|-----------|---------|---------|
| github.com/go-chi/chi/v5 | HTTP router | MIT |
| github.com/jackc/pgx/v5 | PostgreSQL driver | MIT |
| github.com/redis/go-redis/v9 | Redis client | BSD-2 |
| github.com/spf13/cobra | CLI framework | Apache 2.0 |
| github.com/spf13/viper | Configuration | MIT |
| github.com/golang-jwt/jwt/v5 | JWT | MIT |
| github.com/golang-migrate/migrate/v4 | DB migrations | MIT |
| github.com/prometheus/client_golang | Metrics | Apache 2.0 |
| golang.org/x/crypto | Argon2id, etc. | BSD-3 |
| golang.org/x/net | IDN, etc. | BSD-3 |
| golang.org/x/text | Unicode | BSD-3 |

### 11.3 Adding New Dependencies
Before adding a new dependency, check:
1. Can the standard library do this?
2. Is the dependency actively maintained?
3. What is its license?
4. What is its transitive dependency tree?
5. Does it have known vulnerabilities?

---

## 12. Scoring Rules

### 12.1 Scale & Direction
- 0–100 normalized scale
- 100 = healthy / low observed risk
- 0 = very high observed risk

### 12.2 Score Categories
1. **Email Address Quality** (syntax, disposable, role-based, domain health)
2. **Domain Security** (DNS, DNSSEC, nameservers, age, registration)
3. **Sender IP Reputation** (rDNS, DNSBL, ASN, abuse history)
4. **Email Authentication** (SPF, DKIM, DMARC, BIMI, MTA-STS)
5. **Threat Intelligence** (provider findings, lookalike detection)
6. **Overall Assessment** (weighted composite)

### 12.3 Score Computation Rules
- Start at 100 (assume good until evidence says otherwise)
- Deduct points based on findings (each finding has a severity → point impact)
- Finding severity mapping:
  - Critical: -30 to -50 points
  - High: -15 to -30 points
  - Medium: -5 to -15 points
  - Low: -1 to -5 points
  - Info: 0 points (informational only)
- Floor at 0 (never negative)
- Confidence = (data points available / total possible data points)
- Missing data: reduce confidence, NOT score
- Multiple findings of same type: diminishing deduction (not additive)

---

## 13. Release & Versioning

- Semantic Versioning (semver): `vMAJOR.MINOR.PATCH`
- MAJOR: Breaking API changes
- MINOR: New features, backward compatible
- PATCH: Bug fixes, backward compatible
- Pre-release: `v0.x.x` until API stabilizes
- Git tags: `v1.0.0`, `v1.1.0`, etc.
- Changelog: Keep `CHANGELOG.md` updated with every release

---

## 14. Performance Guidelines

- DNS lookups: Cache with TTL-awareness, concurrent where independent
- DNSBL lookups: Concurrent across all configured DNSBLs
- HTTP client: Connection pooling, timeouts on all operations
- Database: Connection pooling (pgx), prepared statements
- Templates: Parsed once at startup, cached
- Static assets: Embed with `//go:embed` or serve from disk with caching headers
- API responses: ETag/If-None-Match where appropriate
- Background jobs: Bounded concurrency, backpressure

---

## 15. Commit & PR Conventions

### Commit Messages
```
type(scope): description

Types: feat, fix, docs, style, refactor, perf, test, build, ci, chore
Scope: email, dns, spf, dkim, dmarc, api, cli, ui, scoring, monitoring, auth, storage
```

Examples:
```
feat(spf): implement recursive include-chain analysis
fix(dns): handle SERVFAIL responses gracefully
test(email): add fuzz test for email parser
docs(api): add OpenAPI spec for email check endpoint
```

### PR Requirements
- Descriptive title and description
- Tests pass
- Linting passes
- Documentation updated if applicable
- No TODO in core logic
- Reviewed security implications
