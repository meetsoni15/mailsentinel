# Changelog

## v0.1.0 (Initial Platform Release)

### Added
- **Standalone Go Library (`pkg/mailsentinel`)**: Email validation, IDNA normalization, disposable/role/free detection, homoglyph & Damerau-Levenshtein lookalike checks, `miekg/dns` analyzer, SPF recursive evaluator, DKIM key parser, DMARC/BIMI/MTA-STS/TLS-RPT checks, concurrent DNSBL engine, and 0–100 explainable scoring engine.
- **External Adapters (`adapters/`)**: SSRF-safe RDAP client, resilient threat-intel adapters (AbuseIPDB, VirusTotal, Safe Browsing, URLhaus, OpenPhish, Spamhaus DQS), and Redis cache + distributed rate limiter.
- **REST API & Storage (`cmd/api`, `internal/api`, `internal/auth`, `internal/storage`)**: Multi-tenant `/api/v1` API with OpenAPI 3.1 spec, Argon2id + JWT + SHA-256 API keys, RBAC, PostgreSQL embedded migrations + memory fallback, Prometheus `/metrics`.
- **Web Dashboard (`web/`, `internal/ui`)**: Dark-themed HTMX + Tailwind CSS + Chart.js UI with double-submit CSRF protection across `/dashboard`, `/email`, `/domain`, `/ip`, `/monitoring`, `/dmarc`, `/threats`, and `/settings`.
- **Monitoring Worker & Alerting (`cmd/worker`, `internal/monitoring`, `internal/notifications`)**: Periodic DNS/auth SHA-256 snapshot diffing, SSRF-safe HMAC webhooks, Slack/SMTP alerting, 1h deduplication, DMARC report persistence, and alert acknowledgment.
- **Deployment & CI/CD**: Multi-stage non-root `Dockerfile`, `docker-compose.yml`, Kubernetes Kustomize manifests, Terraform modules, Cloudflare Zero Trust Tunnel + WAF + Worker deployment, GitHub Actions CI & release workflows.
