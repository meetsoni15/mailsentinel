<div align="center">

```text
 __  __       _ _ ____             _   _            _ 
|  \/  | __ _(_) / ___|  ___ _ __ | |_(_)_ __   ___| |
| |\/| |/ _` | | \___ \ / _ \ '_ \| __| | '_ \ / _ \ |
| |  | | (_| | | |___) |  __/ | | | |_| | | | |  __/ |
|_|  |_|\__,_|_|_|____/ \___|_| |_|\__|_|_| |_|\___|_|
```

### Email Reputation, DNS Posture & Sender Authentication Intelligence Platform

**Official Site:** [**https://mailsentinel.meetsoni.me**](https://mailsentinel.meetsoni.me) · **Latest Release:** [**v0.1.3**](https://github.com/meetsoni15/mailsentinel/releases/latest)

[![Website](https://img.shields.io/badge/Website-mailsentinel.meetsoni.me-38bdf8?style=flat-square&logo=cloudflare&logoColor=white)](https://mailsentinel.meetsoni.me)
[![Release](https://img.shields.io/github/v/release/meetsoni15/mailsentinel?style=flat-square&logo=github&color=34d399)](https://github.com/meetsoni15/mailsentinel/releases/latest)
[![Go Version](https://img.shields.io/badge/Go-1.26.12-00ADD8?style=flat-square&logo=go&logoColor=white)](go.mod)
[![PyPI](https://img.shields.io/pypi/v/mailsentinel?style=flat-square&logo=pypi&logoColor=white)](https://pypi.org/project/mailsentinel/)
[![npm](https://img.shields.io/npm/v/%40meetsoni15%2Fmailsentinel?style=flat-square&logo=npm&logoColor=white)](https://www.npmjs.com/package/@meetsoni15/mailsentinel)
[![CI](https://img.shields.io/github/actions/workflow/status/meetsoni15/mailsentinel/ci.yml?branch=main&label=CI&style=flat-square&logo=githubactions&logoColor=white)](.github/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue?style=flat-square)](LICENSE)

[**Live Site**](https://mailsentinel.meetsoni.me) · [**Install Matrix**](#install-everywhere-v013) · [**10k Benchmark**](#10000-email-benchmark--sample-dataset) · [**SDK Examples**](#multi-language-plug-and-play-examples) · [**Web UI & API**](#web-ui--rest-api) · [**Deploy & Cloudflare**](#deployment--cloudflare) · [**Docs**](#documentation)

</div>

---

**MailSentinel** *(Mail Sentinel)* evaluates email addresses, sending domains, DNS authentication records (`SPF`, `DKIM`, `DMARC`, `BIMI`, `MTA-STS`, `TLS-RPT`), and IP infrastructure with **evidence, confidence scores, explicit limitations, and timestamps** on every finding.

Run it **in-process with zero database** via the standalone Go library or native C-shared FFI SDKs (`C`, `C++`, `Python`, `Node.js/TS`, `Rust`, `Java`, `Ruby`, `C#/.NET`, `PHP`), via the **CLI**, or as a full multi-tenant **REST API + HTMX Security Dashboard + Background Drift Worker**.

> **Core Security & Accuracy Guarantees**
> - **No false certainty**: Syntax, MX, or DNS success never claims a mailbox exists or guarantees inbox delivery.
> - **Privacy by default**: Checked email addresses are never stored unless explicitly opted in (and then stored strictly as HMAC-SHA256 hashes).
> - **Graceful degradation**: Unavailable threat-intel or RDAP sources reduce confidence without unfairly penalizing security scores.
> - **Non-intrusive probing**: Never opens SMTP connections to enumerate mailboxes or brute-forces DKIM selectors.

---

## Install Everywhere (`v0.1.3`)

| Target | Registry / Asset | Install / Download |
|---|---|---|
| **Go Library** | Go Modules | `go get github.com/meetsoni15/mailsentinel/pkg/mailsentinel@v0.1.3` |
| **Python** | [PyPI](https://pypi.org/project/mailsentinel/) | `pip install mailsentinel` *(bundles Linux/macOS/Windows native libs)* |
| **Node.js / TS** | [npm](https://www.npmjs.com/package/@meetsoni15/mailsentinel) & GitHub Packages | `npm install @meetsoni15/mailsentinel` |
| **Java** | [GitHub Release](https://github.com/meetsoni15/mailsentinel/releases/tag/v0.1.3) & GitHub Packages | Download `mailsentinel-0.1.3.jar` *(JNA native libs embedded inside JAR)* |
| **Ruby** | [GitHub Release](https://github.com/meetsoni15/mailsentinel/releases/tag/v0.1.3) & GitHub Packages | `gem install mailsentinel-0.1.3.gem` *(multi-OS native libs bundled)* |
| **C# / .NET 8** | [GitHub Release](https://github.com/meetsoni15/mailsentinel/releases/tag/v0.1.3) & GitHub Packages | `MailSentinel.0.1.3.nupkg` *(RID native binaries bundled)* |
| **Rust** | [GitHub Release](https://github.com/meetsoni15/mailsentinel/releases/tag/v0.1.3) & Git | `mailsentinel = { git = "https://github.com/meetsoni15/mailsentinel", tag = "v0.1.3" }` |
| **PHP 8.1+** | [GitHub Release](https://github.com/meetsoni15/mailsentinel/releases/tag/v0.1.3) | `mailsentinel-php_v0.1.3.tar.gz` *(bundled native libs + `ext-ffi`)* |
| **C / C++** | [GitHub Release](https://github.com/meetsoni15/mailsentinel/releases/tag/v0.1.3) | `libmailsentinel_v0.1.3_<os>-<arch>.tar.gz` + `mailsentinel.h` / `.hpp` |
| **CLI & Servers** | [GitHub Release](https://github.com/meetsoni15/mailsentinel/releases/tag/v0.1.3) | `mailsentinel_v0.1.3_<os>_<arch>.tar.gz` (`mailsentinel`, `-api`, `-worker`) |
| **Docker** | GHCR | `docker pull ghcr.io/meetsoni15/mailsentinel:v0.1.3` |

---

## Architecture & Scoring Pipeline

```mermaid
flowchart LR
  subgraph SDKs["In-Process Standalone SDKs (No DB / No Server)"]
    GO["Go Library<br/>pkg/mailsentinel"]
    FFI["C-Shared ABI<br/>cmd/cshared · libmailsentinel"]
    LANG["C · C++ · Python · Node/TS · Rust<br/>Java · Ruby · C#/.NET · PHP"]
    GO --> FFI --> LANG
  end

  subgraph Platform["SaaS Platform & Automation"]
    CLI["CLI<br/>cmd/cli"]
    API["REST API + HTMX UI<br/>cmd/api · :8080"]
    WRK["Monitoring Worker<br/>cmd/worker · :8081"]
    PG[("PostgreSQL 16")]
    RD[("Redis 7")]
    CF["Cloudflare Tunnel<br/>+ Edge WAF / Worker"]
    CLI --> GO
    API --> GO
    WRK --> GO
    API --> PG
    API --> RD
    WRK --> PG
    CF --> API
  end
```

```mermaid
flowchart TD
  IN["Target: Email / Domain / IP"] --> CHK["Analyzers: Syntax · IDNA · DNS · RDAP · SPF · DKIM · DMARC · DNSBL"]
  CHK --> FND["Findings (Evidence · Severity · Confidence · Limitations · Timestamp)"]
  FND --> ENG["Explainable Scoring Engine (0–100, 100 = Healthy / Low Risk)"]
  ENG --> OUT["Category Scores + Overall Assessment + Remediation Advice"]
```

---

## 10,000-Email Benchmark & Sample Dataset

MailSentinel includes a reproducible **10,000-email corpus** ([`examples/benchmark/emails_10k.txt`](examples/benchmark/emails_10k.txt)), **all 10,000 evaluated CSV rows** ([`examples/benchmark/results_10k.csv`](examples/benchmark/results_10k.csv)), and aggregate metrics + full JSON samples ([`examples/benchmark/summary_10k.json`](examples/benchmark/summary_10k.json)).

Measured with `go run ./examples/benchmark -count=10000 -out=examples/benchmark` (8 concurrent workers, deterministic offline DNS resolver):

| Metric | Observed Result | What Was Detected |
|---|---|---|
| **Emails Evaluated** | `10,000` | Full synthetic multi-category test corpus |
| **Total Duration & Throughput** | `139 ms` (`71,640 emails/sec`) | Thread-safe concurrent `Scanner.CheckEmail` |
| **Syntax Valid / Invalid** | `9,500` / `500` | RFC 5321/5322 validation (`missing @`, `bad..dots`, whitespace) |
| **Disposable Domains** | `1,250` | `mailinator.com`, `guerrillamail.com`, `yopmail.com`, `tempmail.com`, etc. |
| **Role-Based / Free / Plus-Tags** | `1,000` / `1,000` / `500` | `admin@`, `security@`, `gmail.com`, `dev+ci@gmail.com` |
| **IDN / Homoglyphs / Typos** | `1,000` / `500` / `750` | Punycode (`münchen.example`), Cyrillic `і`/`а` lookalikes, `gmai1.com` |
| **Score Distribution (0–100)** | Avg `82.7` | `80–100`: `7,250` · `50–79`: `1,750` · `0–49`: `1,000` |

<details>
<summary><strong>Inspect Sample Rows from <code>examples/benchmark/results_10k.csv</code> &amp; Full JSON Finding</strong></summary>

```csv
index,email,valid,syntax_valid,domain_exists,has_mx,is_disposable,is_role_based,is_free_provider,has_plus_address,is_idn,suspicious,score,confidence,explanation
1,alice.smith.t11@acme.example.com,true,true,true,true,false,false,false,false,false,false,100.0,0.90,Email quality score: 100/100 (confidence: 90%).
10,temp-1a@guerrillamail.com,true,true,true,false,true,false,false,false,false,false,50.0,0.80,Email quality score: 50/100 (confidence: 80%).
11,temp-1b@yopmail.com,true,true,true,true,true,false,false,false,false,false,50.0,0.90,Email quality score: 50/100 (confidence: 90%).
```

See all 10,000 rows in [`examples/benchmark/results_10k.csv`](examples/benchmark/results_10k.csv) and complete finding JSON objects (including evidence, confidence, limitations, and timestamps) in [`examples/benchmark/summary_10k.json`](examples/benchmark/summary_10k.json).

</details>

---

## Multi-Language Plug-and-Play Examples

Use MailSentinel in-process across any language with zero database or web server required. Full runnable files live in [`examples/languages/`](examples/languages/README.md) and [`sdks/`](sdks/README.md).

<details open>
<summary><strong>Go</strong> — Native standalone library (<code>examples/basic/main.go</code>)</summary>

```go
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/meetsoni15/mailsentinel/pkg/mailsentinel"
)

func main() {
	scanner, err := mailsentinel.New(
		mailsentinel.WithTimeout(10*time.Second),
		mailsentinel.WithDNSResolver("1.1.1.1:53"),
		mailsentinel.WithDNSSEC(true),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = scanner.Close() }()

	res, err := scanner.CheckEmail(context.Background(), "hello@example.com")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Email: %s | Valid: %v | HasMX: %v | Score: %.0f/100\n",
		res.Email, res.Valid, res.HasMX, res.Score.Value)
}
```

</details>

<details open>
<summary><strong>Python</strong> — Zero-dependency <code>ctypes</code> SDK (<code>pip install mailsentinel</code>) + Observed Output</summary>

```python
from mailsentinel import Scanner

with Scanner(timeout_ms=1000, dns_resolver="127.0.0.1:1", dnsbl_zones=[]) as scanner:
    for email in [
        "alice.smith@acme.example.com",
        "temp@mailinator.com",
        "security@acme.example.com",
        "dev+ci@gmail.com",
        "billing@gmai1.com",
        "login@gmaіl.com",
        "invalid-email",
    ]:
        res = scanner.check_email(email)
        print(email, "-> score:", res["score"]["value"], "disposable:", res["is_disposable"])
```

**Observed output (`examples/languages/python_example.py`)**:
```json
MailSentinel Python SDK v0.1.1
{"email": "alice.smith@acme.example.com", "syntax_valid": true, "disposable": false, "role_based": false, "free_provider": false, "plus_address": false, "homoglyphs": 0, "similar_domains": 0, "score": 100}
{"email": "temp@mailinator.com", "syntax_valid": true, "disposable": true, "role_based": false, "free_provider": false, "plus_address": false, "homoglyphs": 0, "similar_domains": 0, "score": 60}
{"email": "security@acme.example.com", "syntax_valid": true, "disposable": false, "role_based": true, "free_provider": false, "plus_address": false, "homoglyphs": 0, "similar_domains": 0, "score": 100}
{"email": "dev+ci@gmail.com", "syntax_valid": true, "disposable": false, "role_based": false, "free_provider": true, "plus_address": true, "homoglyphs": 0, "similar_domains": 0, "score": 100}
{"email": "billing@gmai1.com", "syntax_valid": true, "disposable": false, "role_based": true, "free_provider": false, "plus_address": false, "homoglyphs": 0, "similar_domains": 1, "score": 90}
{"email": "login@gma\u0456l.com", "syntax_valid": true, "disposable": false, "role_based": false, "free_provider": false, "plus_address": false, "homoglyphs": 1, "similar_domains": 0, "score": 75}
{"email": "invalid-email", "syntax_valid": false, "disposable": false, "role_based": false, "free_provider": false, "plus_address": false, "homoglyphs": 0, "similar_domains": 0, "score": 0}
```

</details>

<details>
<summary><strong>Node.js / TypeScript</strong> — npm (<code>npm install @meetsoni15/mailsentinel</code>)</summary>

File: [`examples/languages/node_example.mjs`](examples/languages/node_example.mjs)

```js
import { Scanner } from "@meetsoni15/mailsentinel";

const scanner = new Scanner({ timeout_ms: 1000, dns_resolver: "127.0.0.1:1", dnsbl_zones: [] });
try {
  for (const email of ["alice.smith@acme.example.com", "temp@mailinator.com", "invalid-email"]) {
    const res = scanner.checkEmail(email);
    console.log(res.email, res.syntax_valid, res.is_disposable, res.score.value);
  }
} finally {
  scanner.close();
}
```

</details>

<details>
<summary><strong>Rust</strong> — Zero-dep Cargo crate (<code>sdks/rust/examples/check_emails.rs</code>) + Observed Output</summary>

```rust
use mailsentinel::Scanner;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let scanner = Scanner::new(r#"{"timeout_ms":1000,"dns_resolver":"127.0.0.1:1","dnsbl_zones":[]}"#)?;
    for email in ["alice.smith@acme.example.com", "temp@mailinator.com", "invalid-email"] {
        println!("{}", scanner.check_email(email)?);
    }
    Ok(())
}
```

**Observed output (`cargo run --example check_emails`)**:
```text
MailSentinel Rust SDK v0.1.1
{"ok":true,"data":{"email":"alice.smith@acme.example.com","syntax_valid":true,"is_disposable":false,...,"score":{"value":100,"confidence":0.35,...}}}
{"ok":true,"data":{"email":"temp@mailinator.com","syntax_valid":true,"is_disposable":true,...,"score":{"value":60,...}}}
{"ok":true,"data":{"email":"invalid-email","syntax_valid":false,...,"score":{"value":0,"confidence":1,...}}}
```

</details>

<details>
<summary><strong>C &amp; C++17</strong> — Direct C ABI &amp; RAII wrapper (<code>sdks/c/example.c</code>, <code>examples/languages/cpp_example.cpp</code>) + Observed Output</summary>

```cpp
#include <iostream>
#include "mailsentinel.hpp"

int main() {
    mailsentinel::Scanner scanner(R"({"timeout_ms":1000,"dns_resolver":"127.0.0.1:1","dnsbl_zones":[]})");
    std::cout << scanner.check_email("temp@mailinator.com") << "\n";
}
```

**Observed output (`sdks/c/example.c` & `cpp_example.cpp`)**:
```text
MailSentinel C SDK version: 0.1.1
Offline check ok: {"ok":true,"data":{"email":"user@mailinator.com","valid":false,"syntax_valid":true,"local_part":"user","domain":"mailinator.com",...
```

</details>

<details>
<summary><strong>Ruby</strong> — Stdlib <code>Fiddle</code> gem (<code>examples/languages/ruby_example.rb</code>) + Observed Output</summary>

```ruby
MailSentinel::Scanner.open({ timeout_ms: 1000, dns_resolver: "127.0.0.1:1", dnsbl_zones: [] }) do |scanner|
  res = scanner.check_email("login@gmaіl.com")
  puts "#{res['email']} homoglyphs=#{res['homoglyphs'].size} score=#{res['score']['value']}"
end
```

**Observed output (`ruby examples/languages/ruby_example.rb`)**:
```json
MailSentinel Ruby SDK v0.1.1
{"email":"alice.smith@acme.example.com","syntax_valid":true,"disposable":false,"role_based":false,"free_provider":false,"plus_address":false,"homoglyphs":0,"similar_domains":0,"score":100}
{"email":"login@gmaіl.com","syntax_valid":true,"disposable":false,"role_based":false,"free_provider":false,"plus_address":false,"homoglyphs":1,"similar_domains":0,"score":75}
```

</details>

<details>
<summary><strong>Java · C# (.NET 8) · PHP 8.1+</strong> — Release Archive &amp; FFI Examples</summary>

- **Java (`mailsentinel-0.1.3.jar`)**: [`examples/languages/java_example/Example.java`](examples/languages/java_example/Example.java)
- **C# / .NET 8 (`MailSentinel.0.1.3.nupkg`)**: [`examples/languages/dotnet_example/Program.cs`](examples/languages/dotnet_example/Program.cs)
- **PHP 8.1+ (`mailsentinel-php_v0.1.3.tar.gz`)**: [`examples/languages/php_example.php`](examples/languages/php_example.php)

</details>

---

## Core Capabilities

| Module | What MailSentinel Analyzes |
|---|---|
| **Email Intelligence** | RFC syntax validation, Unicode NFC + IDNA normalization, disposable/free/role detection, plus-addressing, homoglyphs & Damerau-Levenshtein lookalikes |
| **DNS & Domain Posture** | `A`, `AAAA`, `MX`, `NS`, `TXT`, `CAA`, `SOA`, `CNAME`, `DNSSEC` AD-flag inspection, plus SSRF-safe IANA RDAP registration & age lookups |
| **Email Authentication** | Recursive SPF include-chain & 10-lookup limit diagnostics, selector DKIM key length & algorithm checks, DMARC, BIMI, MTA-STS, TLS-RPT |
| **IP & Threat Intel** | rDNS, FCrDNS, concurrent IPv4/IPv6 DNSBL lookups (filtering Spamhaus policy codes), plus circuit-broken AbuseIPDB, VirusTotal, Safe Browsing, URLhaus & OpenPhish adapters |
| **Scoring Engine** | Explainable `0–100` scoring (`100` = healthy, `0` = high observed risk) across Email Quality, Domain Security, IP Reputation, Authentication, Threat Intel & Overall |
| **Monitoring & Alerts** | Background worker (`cmd/worker`) performing canonical SHA-256 DNS/auth snapshot diffing (`spf_changed`, `dmarc_changed`, `mx_changed`, `ns_changed`, `score_dropped`) with SSRF-safe HMAC webhooks, Slack & SMTP alerts |
| **DMARC Analytics** | Safe RFC 7489 DMARC aggregate XML/gzip parser (XXE-blocked, 5 MiB bounded), sending IP breakdown, unauthorized sender flags & historical storage |
| **Lookalike Detection** | Typo omission, duplication, transposition, adjacent-key, vowel swap, TLD variation, hyphenation & Cyrillic/Latin homoglyph generator with optional DNS checks |

---

## Web UI & REST API

<details>
<summary><strong>Explore All 8 Web Dashboard Pages &amp; <code>/api/v1</code> Endpoints</strong></summary>

- **`/dashboard`**: Organization security posture score, Chart.js health distribution, monitored domain summary, and recent open findings.
- **`/email`**: Real-time HTMX email intelligence checker (syntax, disposable, role, free, plus-tag, homoglyph, typo similarity, MX & findings).
- **`/domain`**: Full domain & selector-based DKIM analyzer (`A`/`AAAA`/`MX`/`NS`/`TXT`/`CAA`/`SOA`, DNSSEC, RDAP, SPF, DKIM, DMARC, BIMI, MTA-STS, TLS-RPT).
- **`/ip`**: IPv4/IPv6 classification (`clean`, `listed`, `suspicious`, `confirmed_malicious`), rDNS/FCrDNS, ASN/RDAP metadata, and DNSBL status table.
- **`/monitoring`**: Domain registration, scheduled check intervals, SHA-256 DNS drift timeline (`spf_changed`, `dmarc_changed`, `mx_changed`, `ns_changed`), and HTMX alert acknowledgment.
- **`/dmarc`**: RFC 7489 DMARC XML/gzip report upload, Chart.js pass/fail visualization, unauthorized sender detection, and persisted report history.
- **`/threats`**: Brand impersonation lookalike domain permutation generator (+ optional live DNS check) and configured provider status.
- **`/settings`**: Organization API key issuance/revocation (`ms_live_...`), webhook/Slack/email alert channel management, and privacy/retention settings.

**Quick API Example**:
```sh
curl -sS http://127.0.0.1:8080/api/v1/domain/analyze \
  -H "X-API-Key: ms_live_YOUR_KEY" \
  -H "Content-Type: application/json" \
  -d '{"domain":"example.com","dkim_selectors":["selector1"]}'
```

</details>

---

## Quick Start

### 1. CLI Mode (Zero Dependencies)

```sh
go build -o bin/mailsentinel ./cmd/cli

./bin/mailsentinel email check user@example.com
./bin/mailsentinel domain analyze example.com --format json
./bin/mailsentinel domain dkim example.com --selector selector1
./bin/mailsentinel ip reputation 93.184.216.34 --format yaml
```

### 2. Full Platform via Docker Compose

```sh
cp .env.example .env
# Edit MAILSENTINEL_JWT_SECRET, MAILSENTINEL_HMAC_SECRET, and POSTGRES_PASSWORD
docker compose up -d --build
```

Open `http://127.0.0.1:8080/` for the Web UI (`/` redirects to `/dashboard` once signed in) or query `/api/v1/` (OpenAPI 3.1 spec at [`docs/openapi.yaml`](docs/openapi.yaml)).

Optional profiles:
- **Prometheus metrics**: `docker compose --profile observability up -d`
- **Cloudflare Zero Trust Tunnel**: `CLOUDFLARE_TUNNEL_TOKEN=... docker compose --profile cloudflare up -d`

### 3. Local API + Worker Binary Mode

```sh
go build -o bin/mailsentinel-api ./cmd/api
go build -o bin/mailsentinel-worker ./cmd/worker

# Runs with PostgreSQL if MAILSENTINEL_DATABASE_DSN is set, or in-memory store otherwise
./bin/mailsentinel-api
./bin/mailsentinel-worker
```

---

## Deployment & Cloudflare

| Target | Path | Highlights |
|---|---|---|
| **Docker** | [`Dockerfile`](Dockerfile), [`docker-compose.yml`](docker-compose.yml) | Non-root UID `10001`, `read_only: true`, `no-new-privileges`, PostgreSQL 16 + Redis 7 |
| **Kubernetes** | [`deployments/kubernetes/`](deployments/kubernetes/kustomization.yaml) | Restricted Pod Security, Kustomize, StatefulSet, Migrate Job, HPA, Ingress |
| **Terraform** | [`deployments/terraform/`](deployments/terraform/main.tf) | Reproducible Kubernetes namespace, secrets, API & worker provisioning |
| **Cloudflare** | [`wrangler.jsonc`](wrangler.jsonc), [`deployments/cloudflare/`](deployments/cloudflare/README.md) | Direct Wrangler static site deploy ([`site/.assetsignore`](site/.assetsignore)), Terraform Zero Trust Tunnel (`cloudflared`), strict TLS 1.2/1.3, WAF `/metrics` block, K8s `cloudflared`, and Edge Proxy Worker |
| **GitHub Actions** | [`.github/workflows/`](.github/workflows/ci.yml) | `ci.yml` (Go vet, `golangci-lint`, `-race`, parser fuzzing, `govulncheck`, Docker, Terraform, all SDK tests), `release.yml`, `pages.yml`, and `cloudflare.yml` |

---

## Security Controls Built In

- **HTTP & Browser**: `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, double-submit CSRF tokens, `HttpOnly`/`SameSite=Lax` cookies, 1 MiB JSON & 5 MiB DMARC XML caps.
- **Auth & Multi-Tenancy**: Argon2id password hashing, HS256 JWT sessions, SHA-256 hashed API keys (`ms_live_...`), strict organization-scoped queries, RBAC permissions, and audit logs.
- **SSRF & XXE Safety**: Custom connect-time `net.Dialer` IP validation blocking loopback/private/link-local (`169.254.0.0/16`) destinations in RDAP, threat adapters, and webhook alerts; `<!DOCTYPE` / `<!ENTITY` rejection in DMARC XML parsing.

---

## Documentation

| Guide | Topic |
|---|---|
| [**Official Site & Live Docs**](https://mailsentinel.meetsoni.me) | Interactive labs (`mailsentinel.meetsoni.me`) &amp; [Engineering Blog (`blog.html`)](https://mailsentinel.meetsoni.me/blog.html) |
| [**Medium Engineering Article**](docs/blog-medium.md) | End-to-end architecture deep dive (copy-ready for Medium) |
| [**Installation**](docs/installation.md) & [**Quick Start**](docs/quickstart.md) | Binary downloads, SDK setup, and 5-minute SaaS startup |
| [**Architecture**](docs/architecture.md) & [**Database Schema**](docs/database.md) | Layer design, ER diagram, and 21 PostgreSQL tables/migrations |
| [**Go Library Guide**](docs/library-guide.md) & [**Multi-Language SDKs**](sdks/README.md) | Standalone Go API options and FFI packages across 9 languages |
| [**10k Email Benchmark**](examples/benchmark/README.md) & [**Code Examples**](examples/languages/README.md) | 10,000-email dataset, CSV results, and runnable multi-lang scripts |
| [**CLI Reference**](docs/cli-reference.md) & [**REST API Reference**](docs/api-reference.md) | Commands, output formats, auth, and [OpenAPI 3.1 Spec](docs/openapi.yaml) |
| [**Configuration**](docs/configuration.md) & [**Providers**](docs/providers.md) | `MAILSENTINEL_*` env vars, RDAP, DNSBLs & circuit-broken adapters |
| [**Security Model**](docs/security.md) & [**Backup & Restore**](docs/backup-restore.md) | Threat model, SSRF/XXE/CSRF guards, `pg_dump`/`pg_restore` & retention |
| [**Deployment**](docs/deployment.md) & [**Cloudflare Guide**](deployments/cloudflare/README.md) | Docker Compose, Kubernetes, Terraform, and Cloudflare Zero Trust Tunnel |
| [**Release Guide**](docs/releasing.md) · [**Contributing**](docs/contributing.md) · [**Changelog**](CHANGELOG.md) | Automated tag releases, local checks, and version history |

---

## Development

```sh
make test-race      # Run full Go test suite with -race
make test-sdks      # Build libmailsentinel & run C/Python/Node/Ruby/Rust SDK tests
make vet            # Run go vet ./...
make fuzz           # Run parser fuzz tests
make build          # Build mailsentinel, mailsentinel-api, and mailsentinel-worker
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
