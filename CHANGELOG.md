# Changelog

## v0.1.3 (Multi-Language SDKs & Automated Releases)

### Added
- **In-Process C-Shared FFI (`cmd/cshared`)**: `libmailsentinel.so` / `libmailsentinel.dylib` / `mailsentinel.dll` + C/C++ headers (`mailsentinel.h`, `mailsentinel.hpp`) exposing thread-safe scanner handles without database or HTTP server requirements.
- **Cross-Language SDKs (`sdks/`)**: Zero-server SDKs for **Python** (PyPI `mailsentinel`), **Node.js / TypeScript** (npm & GitHub Packages `@meetsoni15/mailsentinel`), **Java** (`mailsentinel.jar` with JNA native libraries embedded + GitHub Packages Maven), **Ruby** (`.gem` + GitHub Packages), **C# / .NET 8** (`.nupkg` with RID native binaries + GitHub Packages NuGet), **Rust** (`.crate` + Git dependency), **C/C++**, and **PHP 8.1+** (`ext-ffi` archive).
- **10,000-Email Benchmark & Multi-Language Examples (`examples/benchmark/`, `examples/languages/`)**: Reproducible 10k-email corpus (`emails_10k.txt`), 10k-row CSV outputs (`results_10k.csv`), aggregate summary (`summary_10k.json`), and runnable scripts across all 9 languages.
- **Landing Site & Production Docs (`site/`, `docs/`)**: SEO landing page published at `https://mailsentinel.meetsoni.me` plus installation, quickstart, database schema, backup/restore, releasing, and contributing guides.
- **Release Automation (`.github/workflows/release.yml`)**: Single-workflow cross-platform release pipeline publishing to PyPI, npmjs.org, GHCR, GitHub Packages, and GitHub Releases (`v0.1.3`).

## v0.1.0 (Initial Platform Release)

### Added
- **Standalone Go Library (`pkg/mailsentinel`)**: Email validation, IDNA normalization, disposable/role/free detection, homoglyph & Damerau-Levenshtein lookalike checks, `miekg/dns` analyzer, SPF recursive evaluator, DKIM key parser, DMARC/BIMI/MTA-STS/TLS-RPT checks, concurrent DNSBL engine, and 0–100 explainable scoring engine.
- **External Adapters (`adapters/`)**: SSRF-safe RDAP client, resilient threat-intel adapters (AbuseIPDB, VirusTotal, Safe Browsing, URLhaus, OpenPhish, Spamhaus DQS), and Redis cache + distributed rate limiter.
- **REST API & Storage (`cmd/api`, `internal/api`, `internal/auth`, `internal/storage`)**: Multi-tenant `/api/v1` API with OpenAPI 3.1 spec, Argon2id + JWT + SHA-256 API keys, RBAC, PostgreSQL embedded migrations + memory fallback, Prometheus `/metrics`.
- **Web Dashboard (`web/`, `internal/ui`)**: Dark-themed HTMX + Tailwind CSS + Chart.js UI with double-submit CSRF protection across `/dashboard`, `/email`, `/domain`, `/ip`, `/monitoring`, `/dmarc`, `/threats`, and `/settings`.
- **Monitoring Worker & Alerting (`cmd/worker`, `internal/monitoring`, `internal/notifications`)**: Periodic DNS/auth SHA-256 snapshot diffing, SSRF-safe HMAC webhooks, Slack/SMTP alerting, 1h deduplication, DMARC report persistence, and alert acknowledgment.
- **Deployment & CI/CD**: Multi-stage non-root `Dockerfile`, `docker-compose.yml`, Kubernetes Kustomize manifests, Terraform modules, Cloudflare Zero Trust Tunnel + WAF + Worker deployment, and GitHub Actions CI (`golangci-lint`, `-race`, parser fuzzing, `govulncheck`, SDK tests).
