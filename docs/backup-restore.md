# Backup & Restore Guide

## 1. PostgreSQL Logical Backup

Use `pg_dump` in custom compressed format so point-in-time table/schema restores remain portable across PostgreSQL minor versions:

```sh
pg_dump "$MAILSENTINEL_DATABASE_DSN" \
  --format=custom \
  --no-owner \
  --no-acl \
  --file="mailsentinel-$(date -u +%Y-%m-%dT%H%M%SZ).dump"
```

Verify archive integrity before rotating backups:

```sh
pg_restore --list mailsentinel-*.dump >/dev/null
```

## 2. Docker Compose Volume Backup

If running via [docker-compose.yml](../docker-compose.yml):

```sh
docker compose exec -T postgres pg_dump -U "${POSTGRES_USER:-mailsentinel}" -Fc "${POSTGRES_DB:-mailsentinel}" > mailsentinel.dump
```

## 3. Restore Procedure

Stop `api` and `worker` instances (to avoid concurrent writes or migration locks), restore, and restart:

```sh
docker compose stop api worker
pg_restore --clean --if-exists --no-owner --dbname="$MAILSENTINEL_DATABASE_DSN" mailsentinel.dump
docker compose start api worker
```

## 4. Data Retention & Privacy Controls

MailSentinel configures default retention horizons in [config.go](../internal/config/config.go) (`CheckResultsDays: 90`, `AuditLogsDays: 365`, `DNSSnapshotsDays: 180`), and `email_checks` rows store `email_hash` (HMAC-SHA256) with `expires_at` rather than plaintext email addresses by default.
