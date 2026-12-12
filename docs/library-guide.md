# Go Library Guide

`github.com/meetsoni15/mailsentinel/pkg/mailsentinel` is a thread-safe standalone Go library that runs without PostgreSQL, Redis, or the MailSentinel web server.

## Installation

```sh
go get github.com/meetsoni15/mailsentinel/pkg/mailsentinel
```

## Quick Start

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
		mailsentinel.WithConcurrency(8),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer scanner.Close()

	res, err := scanner.CheckEmail(context.Background(), "hello@example.com")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Score=%.1f Confidence=%.2f SyntaxValid=%v\n",
		res.Score.Value, res.Score.Confidence, res.SyntaxValid)
}
```

## Available Methods

- `CheckEmail(ctx, email)` / `AnalyzeEmail(ctx, email)`
- `CheckDomain(ctx, domain)` / `AnalyzeDomain(ctx, domain)`
- `CheckIP(ctx, ip)`
- `CheckSPF(ctx, domain)`
- `CheckDKIM(ctx, domain, selector)`
- `CheckDMARC(ctx, domain)`
- `CheckMX(ctx, domain)`
- `CheckReputation(ctx, target)`

## Functional Options

- `WithTimeout(time.Duration)`
- `WithConcurrency(int)`
- `WithDNSResolver(addr string)` or `WithCustomResolver(DNSResolver)`
- `WithDNSSEC(bool)`
- `WithRDAPClient(RDAPClient)` (e.g., `adapters/rdap.NewClient()`)
- `WithProviders(...ThreatProvider)` (e.g., `adapters/reputation`)
- `WithCache(Cache)` (e.g., `adapters/cache/redis.NewCache(...)`)
- `WithStorage(Storage)`
- `WithDNSBLs([]DNSBLZone)`
- `WithDisposableChecker(DisposableChecker)`
- `WithScoringWeights(ScoringWeights)` / `WithProviderWeights(map[string]float64)`
- `WithReputationChecks(bool)`
