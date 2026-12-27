# Building MailSentinel: An In-Process Email Reputation & DNS Security Engine in Go Across 9 Languages

### Why we replaced opaque email-validation APIs and fragile regexes with an explainable, zero-DB-dependency security engine hitting 71,640 emails/sec — with live browser labs included

> **Try it live while reading:** Every concept in this article has an interactive browser lab at **[mailsentinel.meetsoni.me](https://mailsentinel.meetsoni.me)** — inspect real domains via Cloudflare DNS-over-HTTPS, fix broken SPF/DMARC records in real time, and generate lookalike typosquatting permutations.

---

## 1. The Problem With How Most Apps "Check" Email Addresses

Almost every SaaS signup form, fraud pipeline, or security scanner handles email validation in one of two flawed ways:

1. **A regex plus `net.LookupMX`**: Catches missing `@` signs, misses Cyrillic homoglyphs like `login@gmaіl.com`, ignores disposable providers, and stays blind to whether the domain publishes `v=spf1 +all` or has no DMARC policy at all.
2. **Intrusive SMTP `RCPT TO` pinging (or third-party black-box APIs)**: Sends raw SMTP probes across the internet — triggering catch-all false positives, getting your IPs blocklisted, and still offering zero guarantees that an email will actually reach an inbox.

When designing **[MailSentinel](https://github.com/meetsoni15/mailsentinel)**, we started from three non-negotiable engineering rules:

- **Never claim mailbox existence or inbox placement** from syntax, DNS, or SMTP heuristics.
- **Attach evidence, confidence (`0.0–1.0`), explicit limitations, and UTC timestamps to every finding.**
- **Run everywhere without requiring a database or sidecar daemon** — while still scaling cleanly into a multi-tenant PostgreSQL + Redis + HTMX SaaS platform when teams need continuous monitoring.

---

## 2. Architecture: One Pure Go Core, Four Delivery Surfaces

MailSentinel splits its intelligence engine (`pkg/mailsentinel`) completely away from persistence, caching, HTTP transport, and UI rendering:

```text
+----------------------------------------------------------------------+
|                         Delivery Surfaces                            |
|  cmd/cli (Cobra)  |  cmd/api (Chi + HTMX)  |  cmd/worker  | cshared  |
+----------------------------------------------------------------------+
|                      Application Services                            |
|  internal/auth (Argon2id + RBAC)  |  internal/monitoring (DNS Drift) |
|  internal/dmarc (XXE-safe XML)    |  internal/notifications (HMAC)   |
+----------------------------------------------------------------------+
|                   Pluggable Storage & Cache                          |
|  internal/storage/postgres (pgx/v5, 21 tables) | memory | Redis TTL  |
+----------------------------------------------------------------------+
|               Standalone Core Engine (pkg/mailsentinel)              |
|  Email & Homoglyphs · SPF/DKIM/DMARC · BIMI/MTA-STS · RDAP · DNSBL   |
+----------------------------------------------------------------------+
```

*Explore every layer interactively at [mailsentinel.meetsoni.me/#architecture](https://mailsentinel.meetsoni.me/#architecture).*

Because `Cache`, `Storage`, `RDAPClient`, and `ThreatProvider` are plain Go interfaces, importing `github.com/meetsoni15/mailsentinel/pkg/mailsentinel` pulls zero databases, zero message brokers, and zero global mutable state into your binary:

```go
scanner, err := mailsentinel.New(
    mailsentinel.WithTimeout(10 * time.Second),
    mailsentinel.WithDNSResolver("1.1.1.1:53"),
    mailsentinel.WithReputationChecks(true),
)
if err != nil {
    log.Fatal(err)
}
defer func() { _ = scanner.Close() }()

res, err := scanner.AnalyzeEmail(ctx, "hello@example.com")
```

---

## 3. Deep DNS Authentication Diagnostics (Not Just Pass/Fail)

A naive check runs `LookupTXT` and asks "does a string starting with `v=spf1` exist?" In real-world domains, broken email authentication hides inside the details:

### Recursive SPF Budget Evaluation (RFC 7208)
RFC 7208 caps SPF evaluation at **10 DNS-querying mechanisms** (`include:`, `a`, `mx`, `ptr`, `exists:`, `redirect=`) and **2 void lookups** (`maxSPFLookups = 10`, `maxSPFVoidLookup = 2`). Exceeding 10 causes receivers to fail SPF with `PermError`. MailSentinel recursively traverses `include:` chains, detects circular includes, flags deprecated `ptr` mechanisms, warns on permissive `+all` / `?all` / `~all`, and counts duplicate `v=spf1` TXT records.

### Honest Selector-Based DKIM Analysis
Exhaustive brute-forcing of DKIM selectors across DNS is both noisy and impossible to guarantee. MailSentinel parses public keys (`p=`) cleanly for user-supplied or configured selectors (`selector._domainkey.domain`), flags revoked empty keys (`p=`), checks RSA bit lengths (`< 1024` critical, `< 2048` weak warning), validates Ed25519 keys, and explicitly lists the non-exhaustive selector constraint inside `Limitations`.

### DMARC, BIMI, MTA-STS, and TLS-RPT
Beyond `_dmarc.<domain>` policy enforcement (`p=none` vs `quarantine` vs `reject`), strict/relaxed alignment (`adkim`, `aspf`), subdomain overrides (`sp=`), and percentage sampling (`pct=`), MailSentinel checks `_bimi`, `_mta-sts` + HTTPS policy descriptors, and `_smtp._tls` TLS-RPT endpoints — producing an actionable remediation string on every failed check.

*Test how broken SPF lookup chains and `p=none` DMARC records react to instant remediation in the [SPF / DMARC Lab](https://mailsentinel.meetsoni.me/#workbench).*

---

## 4. Explainable 0–100 Scoring That Never Punishes Upstream Outages

In MailSentinel, **`100` means healthy / lowest observed risk** and **`0` means very high observed risk**.

The platform scores five independent pillars plus an aggregate weighted score:

1. Email Address Quality
2. Domain Security
3. Sender IP Reputation
4. Email Authentication (SPF, DKIM, DMARC, BIMI, MTA-STS)
5. Threat Intelligence (DNSBLs, AbuseIPDB, VirusTotal, Safe Browsing, URLhaus, OpenPhish)

**Here is the rule most scoring engines get wrong:**

If an external RDAP server times out or a threat-intel API hits a rate limit, many tools either invent defaults or drag the score toward zero. MailSentinel **excludes unavailable sources from the weighted denominator** and instead **lowers the `Confidence` metric**.

- No false-positive domain blocking during upstream outages.
- Full transparency in every JSON payload via `Explanation` and per-finding `Limitations`.

*Experiment with category weights and simulated timeouts in the [Scoring Engine Simulator](https://mailsentinel.meetsoni.me/#scoring).*

---

## 5. Defending the Scanner Itself

A security platform parses untrusted external inputs — TXT records, RDAP JSON, webhook destinations, and third-party DMARC XML aggregate reports. We hardened every boundary in code:

- **Connect-Time SSRF & DNS Rebinding Protection (`adapters/rdap/safenet.go`, `internal/notifications/dispatcher.go`)**: Rather than checking URLs with a naive regex before `http.Get` (which is vulnerable to TOCTOU DNS rebinding), MailSentinel uses a custom `net.Dialer` `Control` hook that inspects every resolved IP right at TCP connect time — blocking loopback, RFC 1918 private subnets, cloud metadata (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), and multicast ranges, with cross-host redirects disabled.
- **XXE-Safe DMARC Aggregate XML Parser (`internal/dmarc/parser.go`)**: Rejects any XML payload containing `<!DOCTYPE` or `<!ENTITY` declarations upfront and caps uploads at `5 MiB` (`1 MiB` for standard JSON API requests).
- **Privacy by Default**: Checked email addresses are never stored by default. When optional audit history is enabled (`store_history`), only an `HMAC-SHA256` digest (`email_hash`) is persisted.
- **Multi-Tenant SaaS Controls**: Argon2id password hashing (`time=3`, `memory=64 MiB`, `threads=2`), SHA-256 hashed API keys (`ms_live_...` shown once), constant-time double-submit CSRF tokens, `Content-Security-Policy` / `Strict-Transport-Security`, and strict `org_id` SQL scoping across all 21 PostgreSQL tables.

---

## 6. One Go Engine, Plug-and-Play Across 9 Languages (`cmd/cshared`)

Rewriting RFC email parsers, Punycode normalization, SPF recursion, and SSRF-safe RDAP clients separately for Python, Node.js, Java, Rust, Ruby, C#, PHP, and C++ guarantees behavior drift and bugs.

Instead, we exposed `pkg/mailsentinel` through a thin, thread-safe C-shared ABI in `cmd/cshared`:

- `ms_scanner_new(config_json)` stores a `*ms.Scanner` instance in a lock-free handle registry (`atomic.Uint64` + `sync.Map`) and returns a `uint64` handle.
- `ms_check_email`, `ms_analyze_domain`, `ms_check_ip`, `ms_check_spf`, `ms_check_dkim`, `ms_check_dmarc`, `ms_check_mx`, and `ms_check_reputation` return uniform `{"ok": true, "data": ...}` JSON envelopes.
- `ms_free_string` cleanly frees Go-allocated `C.CString` buffers across language boundaries.

In GitHub Actions (`.github/workflows/release.yml`), every semantic tag compiles native shared libraries (`libmailsentinel.so`, `libmailsentinel.dylib`, `mailsentinel.dll`) across **Linux (`amd64`/`arm64`), macOS (`arm64`), and Windows (`amd64`)**, embeds them directly into language packages, and distributes them automatically:

- **Go**: `go get github.com/meetsoni15/mailsentinel/pkg/mailsentinel@v0.1.3`
- **Python (PyPI)**: `pip install mailsentinel` (`ctypes`, zero C compiler required at install time)
- **Node.js / TypeScript (npm)**: `npm install @meetsoni15/mailsentinel` (`koffi` C-FFI)
- **Java / Ruby / C# / Rust / PHP / C++**: Self-contained `.jar` (JNA), `.gem` (`Fiddle`), `.nupkg` (`NativeLibrary` P/Invoke), `.crate`, and release tarballs attached to every [GitHub Release](https://github.com/meetsoni15/mailsentinel/releases/latest).

### Example: Same Core Engine in Python and Node.js

```python
from mailsentinel import Scanner

with Scanner(timeout_ms=5000, enable_rdap=True) as scanner:
    result = scanner.check_email("login@gmaіl.com")
    print(result["score"]["value"], result["homoglyph_suspects"])
```

```javascript
import { Scanner } from "@meetsoni15/mailsentinel";

const scanner = new Scanner({ timeout_ms: 5000 });
const domain = scanner.checkDMARC("example.com");
console.log(domain.policy, domain.score.value);
scanner.close();
```

---

## 7. Benchmark: 10,000 Emails in 139 ms

We checked a reproducible 10,000-email corpus (`examples/benchmark/emails_10k.txt`, complete CSV results in `examples/benchmark/results_10k.csv`) using 8 concurrent Go `Scanner` workers against a deterministic offline DNS stub so anyone can reproduce exact timings without hammering public DNS resolvers:

```sh
go run ./examples/benchmark -count=10000 -out=examples/benchmark
```

| Metric | Observed Result |
|---|---|
| **Emails Evaluated** | `10,000` |
| **Total Wall Time** | `139 ms` |
| **Throughput** | `71,640 emails/sec` |
| **Disposable Domains Flagged** | `1,250` |
| **Unicode Homoglyphs Caught** | `500` |
| **Typo Lookalikes Flagged** | `750` |
| **Score Distribution** | `80–100`: `7,250` · `50–79`: `1,750` · `0–49`: `1,000` |

---

## 8. Continuous DNS Drift Monitoring & Edge Deployment

Email security posture degrades silently — a marketing tool gets added to SPF pushing lookups over `10`, someone forgets to renew an MX host, or a subdomain record drops DMARC alignment.

`internal/monitoring.Engine` schedules periodic scans, hashes canonical DNS and authentication snapshots using **SHA-256**, and emits `MonitoringEvent` records + SSRF-safe HMAC-SHA256 webhooks, Slack notifications, or SMTP alerts **only when actual security state drifts**.

For deployment, MailSentinel supports:
1. **Docker Compose** (non-root UID `10001`, read-only rootfs, PostgreSQL 16 + Redis 7 + Prometheus profile)
2. **Kubernetes** (Restricted Pod Security Standards, Kustomize, StatefulSet, HPA, Migrate Job)
3. **Cloudflare Zero Trust Tunnel + Wrangler Static Edge**: Zero inbound origin ports via `cloudflared`, strict TLS 1.2/1.3, automatic `/metrics` blocking at the edge, and automated static deployment of [mailsentinel.meetsoni.me](https://mailsentinel.meetsoni.me) with `.assetsignore` shielding `.wrangler/`, `.dev.vars`, and `.env*` files.

---

## Try MailSentinel Now

- **Interactive Browser Labs**: [mailsentinel.meetsoni.me](https://mailsentinel.meetsoni.me)
- **GitHub Repository & Docs**: [github.com/meetsoni15/mailsentinel](https://github.com/meetsoni15/mailsentinel)
- **Python Package**: `pip install mailsentinel` ([PyPI](https://pypi.org/project/mailsentinel/))
- **Node.js Package**: `npm install @meetsoni15/mailsentinel` ([npm](https://www.npmjs.com/package/@meetsoni15/mailsentinel))
- **Prebuilt CLI, Server & All SDK Releases**: [v0.1.3 Releases](https://github.com/meetsoni15/mailsentinel/releases/latest)

If you are building authentication checks, fraud prevention, or security monitoring in Go or any of its 8 companion languages, give the interactive labs a spin or star the repository on GitHub.
