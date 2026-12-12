# Configuration Reference

MailSentinel loads defaults, optionally overlays a YAML file from `MAILSENTINEL_CONFIG`, and applies `MAILSENTINEL_*` environment variables on top.

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `MAILSENTINEL_ENV` | `development` | Runtime mode (`development`, `staging`, `production`). In `production`, JWT and HMAC secrets must be >= 32 chars. |
| `MAILSENTINEL_HOST` | `0.0.0.0` | HTTP server bind host |
| `MAILSENTINEL_PORT` | `8080` | HTTP server bind port |
| `MAILSENTINEL_WORKER_ADDR` | `:8081` | Worker health server bind address |
| `MAILSENTINEL_DATABASE_DSN` | `""` | PostgreSQL DSN. If omitted, falls back to in-memory storage. |
| `MAILSENTINEL_REDIS_ADDR` | `localhost:6379` | Redis address (setting this automatically enables Redis cache & rate limiting) |
| `MAILSENTINEL_REDIS_PASSWORD` | `""` | Optional Redis password |
| `MAILSENTINEL_DNS_RESOLVER` | `""` | Custom DNS resolver `ip:port` (system resolver used if unset) |
| `MAILSENTINEL_JWT_SECRET` | ephemeral (dev) | HS256 JWT signing key (>= 32 chars required in production) |
| `MAILSENTINEL_HMAC_SECRET` | ephemeral (dev) | HMAC-SHA256 secret for privacy-preserving email hashing (>= 32 chars required in production) |
| `MAILSENTINEL_ABUSEIPDB_KEY` | `""` | Optional AbuseIPDB v2 API key |
| `MAILSENTINEL_VIRUSTOTAL_KEY` | `""` | Optional VirusTotal v3 API key |
| `MAILSENTINEL_SAFEBROWSING_KEY` | `""` | Optional Google Safe Browsing API key |
| `MAILSENTINEL_URLHAUS_KEY` | `""` | Optional abuse.ch Auth-Key |
| `MAILSENTINEL_SPAMHAUS_DQS_KEY` | `""` | Optional Spamhaus DQS key |
| `MAILSENTINEL_SMTP_HOST` / `PORT` / `USER` / `PASS` / `FROM` | `""` | Optional SMTP relay settings for email alert channels |
