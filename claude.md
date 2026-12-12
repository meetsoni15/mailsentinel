# MailSentinel — AI Assistant Project Context

## What This File Is

This file provides context for AI coding assistants (Claude, Gemini, Copilot, etc.) working on the MailSentinel project. Read this before making any changes to the codebase.

---

## Project Identity

**MailSentinel** is a production-quality Email Reputation & Security Intelligence Platform written in Go.

It provides four delivery surfaces:
1. **Standalone Go Library** (`pkg/mailsentinel/`) — importable without any infrastructure
2. **CLI** (`cmd/cli/`) — terminal tool for security engineers
3. **REST API** (`cmd/api/`) — versioned JSON API with auth
4. **Web UI** (`web/`) — HTMX-powered dark-themed cybersecurity dashboard

---

## Architecture Rules

### Library-First Design
- ALL intelligence logic lives in `pkg/mailsentinel/` (public API) backed by `internal/` packages.
- The library MUST work without PostgreSQL, Redis, or any external service.
- The CLI, API, and web server are thin consumers of the library.
- Never import `internal/api/`, `internal/storage/postgres/`, or `cmd/` packages from `pkg/`.

### Package Layout
```
pkg/mailsentinel/      → Public Go library (stable API, no infra deps)
internal/              → Application internals (not importable externally)
  email/               → Email validation, disposable detection
  domain/              → Domain intelligence
  ip/                  → IP reputation
  dns/                 → DNS resolution layer
  authentication/      → SPF, DKIM, DMARC, BIMI, MTA-STS
    spf/
    dkim/
    dmarc/
    bimi/
    mtasts/
  scoring/             → Explainable scoring engine
  intelligence/        → Threat intel, lookalike detection
  monitoring/          → Continuous monitoring engine
  dmarc/               → DMARC aggregate report parser
  storage/             → Storage interfaces and PostgreSQL impl
  auth/                → Authentication, authorization, RBAC
  api/                 → HTTP handlers, middleware, routing
  config/              → Configuration management
  notifications/       → Alert channels (email, webhook, Slack)
  worker/              → Background job processing
adapters/              → Pluggable external integrations
  dns/                 → Custom DNS resolvers
  rdap/                → RDAP client
  reputation/          → Threat intel provider adapters
  storage/             → Optional storage backends
  cache/               → Redis and in-memory cache
cmd/                   → Application entry points
  api/                 → API server binary
  cli/                 → CLI binary
  worker/              → Background worker binary
web/                   → Templates, static assets, components
migrations/            → Database migration files
```

### Dependency Direction
```
pkg/mailsentinel → internal/* → adapters/*
cmd/*            → pkg/mailsentinel, internal/*
web/             → internal/api
```

Never create circular dependencies. The `pkg/` layer must not depend on `internal/` storage implementations.

---

## Coding Standards

### Go Conventions
- **Go version**: 1.23+ (use latest stable features)
- **Formatting**: `gofmt` / `goimports` — no exceptions
- **Linting**: Must pass `golangci-lint run` with the project's `.golangci.yml`
- **Error handling**: Always handle errors. Use `fmt.Errorf("context: %w", err)` for wrapping. Define typed errors in `pkg/mailsentinel/errors.go`.
- **Context**: Every public method takes `context.Context` as first argument.
- **Logging**: Use `log/slog` exclusively. No `fmt.Println` or `log.Printf` in library code.
- **Testing**: `go test -race ./...` must pass. Table-driven tests preferred.
- **Concurrency**: No shared mutable state. Scanner instances must be goroutine-safe.

### Naming Conventions
- Package names: lowercase, single word when possible (`email`, `dns`, `scoring`)
- Interface names: `-er` suffix when single method (`Resolver`, `Provider`), descriptive otherwise (`StorageBackend`)
- Unexported by default; export only what's part of the public API
- Test files: `*_test.go` in the same package (white-box) or `*_test` package (black-box)
- Constants: `CamelCase` for exported, `camelCase` for unexported
- No `utils` or `helpers` packages — put functions where they belong

### Error & Result Types
```go
// Every check result must include:
type Finding struct {
    ID             string          `json:"id"`
    Category       FindingCategory `json:"category"`
    Severity       Severity        `json:"severity"`       // Critical, High, Medium, Low, Info
    Title          string          `json:"title"`
    Description    string          `json:"description"`
    Evidence       []Evidence      `json:"evidence"`
    Confidence     float64         `json:"confidence"`     // 0.0 to 1.0
    Recommendation string          `json:"recommendation"`
    Limitations    []string        `json:"limitations,omitempty"`
    Timestamp      time.Time       `json:"timestamp"`
}
```

### Configuration Pattern
Use functional options for the public API:
```go
scanner, err := mailsentinel.New(
    mailsentinel.WithTimeout(10 * time.Second),
    mailsentinel.WithDNSResolver("1.1.1.1:53"),
)
```

Use struct-based config for internal services:
```go
type Config struct {
    Database DatabaseConfig `yaml:"database"`
    Redis    RedisConfig    `yaml:"redis"`
    // ...
}
```

---

## Security Rules — CRITICAL

This is a security product. Every change must maintain these invariants:

### Never Do
- ❌ Use `fmt.Sprintf` for SQL queries — always use parameterized queries
- ❌ Render user input in templates without escaping — Go templates auto-escape, but verify context
- ❌ Store passwords in plaintext — use Argon2id
- ❌ Store API keys in plaintext — hash with SHA-256
- ❌ Log sensitive data (passwords, API keys, full email addresses in production)
- ❌ Make SMTP connections to verify mailbox existence
- ❌ Brute-force DKIM selectors
- ❌ Send emails without explicit user authorization
- ❌ Scan infrastructure without authorization
- ❌ Claim mailbox existence based on any check result
- ❌ Fabricate intelligence when a provider is unavailable
- ❌ Present heuristic estimates as confirmed facts
- ❌ Interpret a single DNSBL listing as proof of malicious activity
- ❌ Penalize a domain because a data source is unavailable
- ❌ Use `encoding/xml` without disabling external entities and limiting size
- ❌ Follow redirects to private/internal IPs (SSRF)
- ❌ Store checked email addresses by default

### Always Do
- ✅ Use parameterized queries (pgx)
- ✅ Use CSRF tokens on all state-changing web forms
- ✅ Set secure HTTP headers (CSP, HSTS, X-Frame-Options, etc.)
- ✅ Validate and sanitize all inputs
- ✅ Rate limit all endpoints
- ✅ Include request IDs in all responses and logs
- ✅ Audit log security-relevant actions
- ✅ Use `context.Context` with timeouts for all external calls
- ✅ Include evidence, confidence, and limitations in every finding
- ✅ Attribute intelligence to its source provider
- ✅ Track data freshness
- ✅ Degrade gracefully when providers are unavailable

---

## Scoring Convention

- **Scale**: 0–100
- **Direction**: 100 = healthy / low observed risk, 0 = very high observed risk
- **Confidence**: 0.0–1.0 (reflects data completeness, not score certainty)
- **Missing data**: Reduce confidence, do NOT reduce score
- **Categories**: Email Quality, Domain Security, IP Reputation, Email Authentication, Threat Intelligence, Overall

---

## Technology Stack

| Component | Technology | Notes |
|-----------|-----------|-------|
| Language | Go 1.23+ | Standard library preferred |
| HTTP Router | Chi | Lightweight, stdlib-compatible |
| Database | PostgreSQL | pgx driver, golang-migrate |
| Cache | Redis | go-redis, optional |
| Job Queue | NATS | Optional, pluggable |
| Templates | Go html/template | With template inheritance |
| Frontend | HTMX + Tailwind CSS | Minimal JS |
| Charts | Chart.js | Historical data visualization |
| CLI | Cobra | Industry standard |
| Config | Viper or koanf | YAML + env vars |
| Logging | log/slog | Structured, JSON in prod |
| Metrics | Prometheus | promhttp |
| Tracing | OpenTelemetry | Optional |
| Password hash | Argon2id | crypto/argon2 |
| Containers | Docker | Multi-stage, non-root |

---

## Testing Requirements

- **Unit tests**: Every package, table-driven, mock external deps
- **Race detection**: `go test -race ./...` must pass
- **Fuzz tests**: Email parser, SPF parser, DMARC parser, XML parser
- **Integration tests**: API handlers with httptest, DB with testcontainers
- **Mock interfaces**: DNS resolver, storage, cache, reputation providers
- **No flaky tests**: Mock time-dependent logic, don't depend on external services in unit tests
- **Coverage**: Aim for >80% on core packages

---

## Common Tasks

### Adding a New Check Type
1. Define result type in `pkg/mailsentinel/types.go`
2. Implement logic in appropriate `internal/` package
3. Add method to `Scanner` in `pkg/mailsentinel/scanner.go`
4. Add CLI command in `cmd/cli/`
5. Add API endpoint in `internal/api/`
6. Add UI page/section in `web/`
7. Add unit tests
8. Update documentation

### Adding a New Threat Intelligence Provider
1. Implement the `ReputationProvider` interface in `adapters/reputation/`
2. Add provider configuration
3. Register in provider registry
4. Add mock for testing
5. Update provider documentation

### Adding a Database Migration
1. Create migration file in `migrations/` with sequential numbering
2. Write both UP and DOWN migrations
3. Test migration forward and backward
4. Update `docs/database.md`

---

## Files You Should Read First

1. `plan.md` — Full implementation plan with milestones
2. `global.md` — Project-wide rules and conventions
3. `pkg/mailsentinel/scanner.go` — Public API entry point
4. `pkg/mailsentinel/types.go` — Core data types
5. `internal/config/config.go` — Configuration structure
6. `go.mod` — Dependencies

---

## What "Done" Means

A feature is complete when:
1. Source files exist with real implementation (no TODOs in core logic)
2. Unit tests pass with `go test -race`
3. Linting passes with `golangci-lint run`
4. The feature works end-to-end (library → CLI → API → UI as applicable)
5. Documentation is updated
6. No fake data, placeholder interactions, or mock results in production code paths
