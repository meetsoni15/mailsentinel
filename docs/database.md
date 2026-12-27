# Database Schema

MailSentinel uses PostgreSQL 16 (with an embedded migration runner in [migrations/](../migrations/)) and also provides an in-memory store fallback ([internal/storage/memory/](../internal/storage/memory/store.go)) when `MAILSENTINEL_DATABASE_DSN` is unset.

## Entity Relationship Overview

```mermaid
erDiagram
  organizations ||--o{ organization_members : has
  users ||--o{ organization_members : joins
  organizations ||--o{ api_keys : owns
  organizations ||--o{ domains : tracks
  domains ||--o{ domain_assets : contains
  domains ||--o{ dns_snapshots : records
  domains ||--o{ authentication_records : records
  domains ||--o{ reputation_findings : has
  domains ||--o{ monitoring_jobs : schedules
  monitoring_jobs ||--o{ monitoring_events : emits
  monitoring_events ||--o{ alerts : triggers
  alert_channels ||--o{ alerts : delivers
  organizations ||--o{ dmarc_reports : stores
  dmarc_reports ||--o{ dmarc_report_records : summarizes
```

## Tables ([0001_initial_schema.up.sql](../migrations/0001_initial_schema.up.sql))

| Domain | Tables |
|---|---|
| **Identity & Multi-Tenancy** | `users`, `organizations`, `organization_members`, `api_keys` (SHA-256 `key_hash`), `audit_logs` |
| **Domain Assets & Snapshots** | `domains`, `domain_assets`, `dns_snapshots`, `authentication_records` |
| **Checks & Findings** | `email_checks` *(opt-in history using HMAC hashes only)*, `domain_checks`, `ip_checks`, `reputation_findings`, `threat_intelligence` |
| **Monitoring & Alerting** | `monitoring_jobs`, `monitoring_events`, `alert_channels`, `alerts`, `provider_configs` |
| **DMARC Analytics** | `dmarc_reports`, `dmarc_report_records` |

## Running Migrations

```sh
export MAILSENTINEL_DATABASE_DSN="postgres://user:pass@localhost:5432/mailsentinel?sslmode=disable"
./bin/mailsentinel-api migrate up
./bin/mailsentinel-api migrate down
```
