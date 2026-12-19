<div align="center">

```text
 __  __       _ _ ____             _   _            _ 
|  \/  | __ _(_) / ___|  ___ _ __ | |_(_)_ __   ___| |
| |\/| |/ _` | | \___ \ / _ \ '_ \| __| | '_ \ / _ \ |
| |  | | (_| | | |___) |  __/ | | | |_| | | | |  __/ |
|_|  |_|\__,_|_|_|____/ \___|_| |_|\__|_|_| |_|\___|_|
```

### Email Reputation, DNS Posture & Sender Authentication Intelligence Platform

[![Go Version](https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat-square&logo=go&logoColor=white)](go.mod)
[![CI](https://img.shields.io/github/actions/workflow/status/meetsoni15/mailsentinel/ci.yml?branch=main&label=CI&style=flat-square&logo=githubactions&logoColor=white)](.github/workflows/ci.yml)
[![Release](https://img.shields.io/github/actions/workflow/status/meetsoni15/mailsentinel/release.yml?label=Release&style=flat-square&logo=github&logoColor=white)](.github/workflows/release.yml)
[![PyPI](https://img.shields.io/pypi/v/mailsentinel?style=flat-square&logo=pypi&logoColor=white)](https://pypi.org/project/mailsentinel/)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue?style=flat-square)](LICENSE)

[**Website**](https://meetsoni15.github.io/mailsentinel/) · [**Quick Start**](#quick-start) · [**Multi-Language SDKs**](#multi-language-plug-and-play-sdks) · [**Architecture**](#architecture) · [**Capabilities**](#core-capabilities) · [**Deploy & Cloudflare**](#deployment--cloudflare) · [**Docs**](#documentation)

</div>

---

**MailSentinel** *(Mail Sentinel)* evaluates email addresses, sending domains, DNS authentication records (`SPF`, `DKIM`, `DMARC`, `BIMI`, `MTA-STS`, `TLS-RPT`), and IP infrastructure with **evidence, confidence scores, explicit limitations, and timestamps** on every finding.

Run it **in-process with zero database** via the standalone Go library or native C-shared FFI SDKs (`C/C++`, `Python`, `Node.js/TS`, `Rust`, `Java`, `Ruby`, `C#/.NET`, `PHP`), via the **CLI**, or as a full multi-tenant **REST API + HTMX Security Dashboard + Background Drift Worker**.

> **Design Principles**
> - **No false certainty**: Syntax, MX, or DNS success never claims a mailbox exists or guarantees inbox delivery.
> - **Privacy by default**: Checked email addresses are not persisted unless explicitly opted in (and then stored strictly as HMAC-SHA256 hashes).
> - **Graceful degradation**: Unavailable threat-intel or RDAP sources reduce confidence without unfairly penalizing security scores.
> - **Non-intrusive probing**: Never opens SMTP connections to enumerate mailboxes or brute-forces DKIM selectors.

---

## Architecture

```mermaid
flowchart LR
  subgraph SDKs["In-Process Standalone SDKs (No DB / No Server)"]
    GO["Go Library<br/>pkg/mailsentinel"]
    FFI["C-Shared ABI<br/>cmd/cshared · libmailsentinel"]
    LANG["C/C++ · Python · Node/TS · Rust<br/>Java · Ruby · C#/.NET · PHP"]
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

---

## Multi-Language Plug-and-Play SDKs

Use MailSentinel inside any application without running PostgreSQL, Redis, or an HTTP server. Precompiled `libmailsentinel` binaries (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `windows/amd64`) are built and published automatically on tagged releases (`v*.*.*`) via [`.github/workflows/release.yml`](.github/workflows/release.yml).

<details open>
<summary><strong>Go</strong> — Native standalone library (<code>go get github.com/meetsoni15/mailsentinel/pkg/mailsentinel</code>)</summary>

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
	defer scanner.Close()

	res, err := scanner.CheckEmail(context.Background(), "hello@mailinator.com")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("valid=%v disposable=%v score=%.1f\n", res.Valid, res.IsDisposable, res.Score.Value)
}
```

</details>

<details>
<summary><strong>Python</strong> — Zero-dependency <code>ctypes</code> SDK (<code>pip install "git+https://github.com/meetsoni15/mailsentinel.git#subdirectory=sdks/python"</code>)</summary>

```python
from mailsentinel import Scanner

with Scanner(timeout_ms=5000, enable_rdap=True) as scanner:
    res = scanner.check_email("hello@mailinator.com")
    print(res["syntax_valid"], res["is_disposable"], res["score"]["value"])
```

</details>

<details>
<summary><strong>Node.js / TypeScript</strong> — GitHub Packages (<code>npm install @meetsoni15/mailsentinel</code>)</summary>

```js
import { Scanner } from "@meetsoni15/mailsentinel";

const scanner = new Scanner({ timeout_ms: 5000, enable_rdap: true });
try {
  const res = scanner.checkEmail("hello@mailinator.com");
  console.log(res.syntax_valid, res.is_disposable, res.score.value);
} finally {
  scanner.close();
}
```

</details>

<details>
<summary><strong>Rust</strong> — Git Cargo crate (<code>sdks/rust</code>)</summary>

```rust
use mailsentinel::Scanner;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let scanner = Scanner::new(r#"{"timeout_ms":5000}"#)?;
    let json = scanner.check_email("hello@mailinator.com")?;
    println!("{json}");
    Ok(())
}
```

</details>

<details>
<summary><strong>C / C++</strong> — Direct C ABI & RAII wrapper (<code>sdks/c/mailsentinel.h</code>, <code>mailsentinel.hpp</code>)</summary>

```c
#include <stdio.h>
#include "mailsentinel.h"

int main(void) {
    uint64_t scanner = ms_scanner_new("{\"timeout_ms\":5000}");
    char* res = ms_check_email(scanner, "hello@mailinator.com");
    printf("%s\n", res);
    ms_free_string(res);
    ms_scanner_free(scanner);
    return 0;
}
```

</details>

<details>
<summary><strong>Java · Ruby · C# (.NET) · PHP</strong> — GitHub Packages & Composer (<code>sdks/java</code>, <code>sdks/ruby</code>, <code>sdks/dotnet</code>, <code>sdks/php</code>)</summary>

| Language | Package Coordinates / Install | SDK Entrypoint |
|---|---|---|
| **Java** | Maven `com.github.meetsoni15:mailsentinel` (`maven.pkg.github.com`) | [`sdks/java`](sdks/java/README.md) |
| **Ruby** | Gem `mailsentinel` (`rubygems.pkg.github.com`, stdlib `Fiddle`) | [`sdks/ruby`](sdks/ruby/README.md) |
| **C# / .NET** | NuGet `MailSentinel` (`nuget.pkg.github.com`, `net8.0`) | [`sdks/dotnet`](sdks/dotnet/README.md) |
| **PHP** | Composer `meetsoni15/mailsentinel` (`ext-ffi`) | [`sdks/php`](sdks/php/README.md) |

</details>

See [sdks/README.md](sdks/README.md) for registry configuration and `make test-sdks`.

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
| **Cloudflare** | [`deployments/cloudflare/`](deployments/cloudflare/README.md) | Terraform Zero Trust Tunnel (`cloudflared`), proxied DNS CNAME, strict TLS 1.2/1.3, WAF `/metrics` block, K8s `cloudflared`, and Edge Proxy Worker |
| **GitHub Actions** | [`.github/workflows/`](.github/workflows/ci.yml) | `ci.yml` (Go vet, `golangci-lint`, `-race`, parser fuzzing, `govulncheck`, Docker, Terraform, all 8 SDK tests), `release.yml`, and `sdk-release.yml` |

---

## Security Controls Built In

- **HTTP & Browser**: `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, double-submit CSRF tokens, `HttpOnly`/`SameSite=Lax` cookies, 1 MiB JSON & 5 MiB DMARC XML caps.
- **Auth & Multi-Tenancy**: Argon2id password hashing, HS256 JWT sessions, SHA-256 hashed API keys (`ms_live_...`), strict organization-scoped queries, RBAC permissions, and audit logs.
- **SSRF & XXE Safety**: Custom connect-time `net.Dialer` IP validation blocking loopback/private/link-local (`169.254.0.0/16`) destinations in RDAP, threat adapters, and webhook alerts; `<!DOCTYPE` / `<!ENTITY` rejection in DMARC XML parsing.

---

## Documentation

- [**Architecture**](docs/architecture.md)
- [**Go Library Guide**](docs/library-guide.md) & [**Multi-Language SDKs**](sdks/README.md)
- [**Release & Package Publishing**](docs/releasing.md)
- [**CLI Reference**](docs/cli-reference.md)
- [**REST API Reference**](docs/api-reference.md) & [**OpenAPI 3.1 Spec**](docs/openapi.yaml)
- [**Configuration Reference**](docs/configuration.md)
- [**Security & Privacy Model**](docs/security.md)
- [**Threat Intel & RDAP Providers**](docs/providers.md)
- [**Deployment Guide**](docs/deployment.md) & [**Cloudflare Tunnel / Worker Guide**](deployments/cloudflare/README.md)
- [**Changelog**](CHANGELOG.md)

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
