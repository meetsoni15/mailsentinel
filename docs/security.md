# Security & Privacy Model

MailSentinel applies defense-in-depth controls across API transport, persistence, external outbound requests, and privacy.

## Transport & Browser Protections

- **Strict Security Headers** (`internal/api/middleware.go`): `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`.
- **CSRF Protection** (`internal/ui/csrf.go`): Constant-time double-submit cookie validation on all UI state-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`).
- **Session Cookies**: `HttpOnly`, `SameSite=Lax`, and `Secure` when served over HTTPS or `X-Forwarded-Proto: https`.
- **Body Size Caps**: API JSON requests are bounded to `max_body_bytes` (default `1 MiB`), and DMARC XML report uploads are bounded to `5 MiB`.

## Authentication & Access Control

- **Passwords**: Argon2id (`time=3`, `memory=64 MiB`, `threads=2`, 16-byte CSPRNG salt).
- **API Keys**: Stored strictly as SHA-256 digests (`key_hash`); plaintext keys (`ms_live_...`) are shown only once on creation.
- **Tenant Isolation**: Every query scopes records to `org_id`, and RBAC verifies role permissions or scoped API key permissions before executing handlers.

## Outbound SSRF & XML Safety

- **SSRF / DNS Rebinding Guard** (`adapters/rdap/safenet.go`, `internal/notifications/dispatcher.go`): Custom `net.Dialer` validates every resolved IP address at connect time and blocks loopback, link-local (`169.254.0.0/16`), RFC 1918 private, CGNAT (`100.64.0.0/10`), and multicast ranges, and disables cross-host redirects.
- **Safe XML Parsing** (`internal/dmarc/parser.go`): Rejects XML declarations containing `<!DOCTYPE` or `<!ENTITY` before decoding to prevent XXE / billion-laughs expansion.

## Privacy-by-Default & Authorized Probing

- Checked email addresses are never stored by default. When explicit history tracking is enabled (`store_history`), only an HMAC-SHA256 hash (`email_hash`) is recorded.
- Structured logs redact sensitive values.
- MailSentinel never opens SMTP connections to probe mailbox existence, never brute-forces DKIM selectors, and never sends unsolicited emails.
