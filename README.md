# MailSentinel

Email reputation, DNS posture, and sender authentication intelligence in Go.

MailSentinel is structured around a standalone, dependency-free Go library (`pkg/mailsentinel`) with a companion CLI (`cmd/cli`). Every check returns structured findings with explicit evidence, confidence levels, limitations, and timestamps.

## Current Scope (Milestone 1)

- **Standalone Go Library (`pkg/mailsentinel`)**:
  - Thread-safe `Scanner` with functional options (`WithTimeout`, `WithDNSResolver`, `WithCustomResolver`, `WithCache`, `WithStorage`, `WithProviders`, `WithDNSSEC`)
  - RFC-aware email syntax validation, Unicode NFC normalization, IDNA punycode handling, plus-addressing, role-based prefix detection, disposable/free provider classification, homoglyph detection, and Damerau-Levenshtein typo similarity
  - DNS resolver (`miekg/dns`) supporting `A`, `AAAA`, `MX`, `NS`, `TXT`, `CAA`, `SOA`, `PTR`, `CNAME`, and `DNSSEC` AD-flag inspection with TTL-aware caching
  - Email authentication analyzers:
    - **SPF**: recursive include-chain traversal, cycle detection, RFC 7208 10-lookup and 2-void-lookup checks, mechanism validation, and policy diagnostics
    - **DKIM**: selector lookup, RSA key length verification (`<1024`, `<2048`, `>=2048`), Ed25519 detection, revoked (`p=`) and test (`t=y`) flags, SHA-1 deprecation warnings
    - **DMARC**: policy (`none`/`quarantine`/`reject`), subdomain policy, `pct`, alignment (`adkim`/`aspf`), `rua`/`ruf` URI checks
    - **BIMI / MTA-STS / TLS-RPT**: DNS record discovery and tag parsing
  - Reverse DNS and forward-confirmed reverse DNS (`FCrDNS`) checks
- **CLI (`cmd/cli`)**:
  - `email check`, `email analyze`
  - `domain check`, `domain analyze`, `domain dns`, `domain mx`, `domain spf`, `domain dkim`, `domain dmarc`
  - `ip check`, `ip reputation`
  - `report`
  - Output formats: `text`, `json`, `yaml`, `csv`
  - YAML config (`--config` / `~/.mailsentinel.yaml`), environment variables (`MAILSENTINEL_*`), and CI exit codes (`--fail-on-risk`)

## Design Boundaries

- Checks do **not** connect to SMTP servers to probe mailboxes or claim mailbox existence.
- DKIM selectors are never brute-forced; callers supply the selector to inspect.
- Unavailable data sources reduce confidence rather than penalizing scores.

## Quick Start

### Library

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
	)
	if err != nil {
		log.Fatal(err)
	}
	defer scanner.Close()

	res, err := scanner.CheckEmail(context.Background(), "hello@example.com")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Valid=%v Score=%.0f Confidence=%.2f\n", res.Valid, res.Score.Value, res.Score.Confidence)
}
```

### CLI

```sh
go build -o bin/mailsentinel ./cmd/cli

./bin/mailsentinel email check user@example.com
./bin/mailsentinel domain analyze example.com --format json
./bin/mailsentinel domain spf example.com
./bin/mailsentinel domain dkim example.com --selector default
./bin/mailsentinel domain dmarc example.com
./bin/mailsentinel ip reputation 93.184.216.34
```

## Development

```sh
make test-race
make lint
make build-cli
```

## Roadmap

See [plan.md](plan.md) for the milestone breakdown covering reputation scoring, threat intelligence providers, PostgreSQL persistence, REST API, HTMX web interface, continuous monitoring, and deployment manifests.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
