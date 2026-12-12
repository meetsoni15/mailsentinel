# Architecture

MailSentinel separates its core domain/email/IP intelligence engine from HTTP delivery, database storage, and UI rendering so teams can consume it either as an embeddable Go library (`pkg/mailsentinel`) or as a full multi-tenant SaaS deployment (`cmd/api` + `cmd/worker`).

## Component Layers

```text
+-------------------------------------------------------------------+
|                        Delivery Surfaces                          |
|  cmd/cli (Cobra)  |  cmd/api (Chi REST + HTMX UI)  |  cmd/worker  |
+-------------------------------------------------------------------+
|                     Application Services                          |
|  internal/auth  |  internal/monitoring  |  internal/notifications |
|  internal/dmarc |  internal/intelligence/lookalike | internal/ui  |
+-------------------------------------------------------------------+
|                      Persistence & Cache                          |
|  internal/storage/postgres (pgx/v5) | internal/storage/memory     |
|  adapters/cache/redis                                             |
+-------------------------------------------------------------------+
|                      Core Intelligence                            |
|  pkg/mailsentinel (DNS, SPF, DKIM, DMARC, BIMI, MTA-STS, Scoring) |
|  adapters/rdap   |  adapters/reputation (Circuit Breaker + RL)    |
+-------------------------------------------------------------------+
```

## Design Guarantees

1. **Zero Mandatory Runtime Dependencies for the Library**: `pkg/mailsentinel` only requires standard Go and `miekg/dns` / `golang.org/x/*` packages. PostgreSQL, Redis, and third-party threat intelligence APIs are injected through interfaces (`Cache`, `Storage`, `RDAPClient`, `ThreatProvider`).
2. **Evidence & Limitations on Every Finding**: Each analyzer records observable evidence, confidence, limitations (such as selector-based DKIM or absence of mailbox existence guarantees), and timestamps.
3. **Graceful Degradation**: Unreachable RDAP servers or rate-limited threat providers lower the confidence score rather than dropping security scores to zero.
4. **Canonical Drift Detection**: `internal/monitoring.Engine` hashes canonical DNS and authentication snapshots (SHA-256) to emit structured `MonitoringEvent` records only when SPF, DMARC, MX, nameservers, or overall risk scores meaningfully change.
