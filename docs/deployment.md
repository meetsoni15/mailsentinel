# Deployment Guide

MailSentinel supports standalone Docker Compose, Kubernetes (with Kustomize), Terraform, and Cloudflare Zero Trust Tunnel edge deployments.

## 1. Docker Compose (Local / Single-Node)

1. Copy `.env.example` to `.env` and replace `MAILSENTINEL_JWT_SECRET`, `MAILSENTINEL_HMAC_SECRET`, and `POSTGRES_PASSWORD`.
2. Start PostgreSQL, Redis, API server, and Monitoring Worker:

   ```sh
   docker compose up -d --build
   ```

3. Optional Prometheus scraping (`--profile observability`) or Cloudflare Tunnel (`--profile cloudflare`):

   ```sh
   docker compose --profile cloudflare up -d
   ```

Container runtime properties:
- Built via multi-stage [Dockerfile](../Dockerfile) running as non-root UID/GID `10001`.
- Mounted read-only root filesystem (`read_only: true`, `no-new-privileges: true`).

## 2. Kubernetes (`deployments/kubernetes/`)

1. Copy `deployments/kubernetes/secrets.example.yaml` to `secrets.yaml` and fill in production credentials.
2. Apply manifests and run schema migrations:

   ```sh
   kubectl apply -f deployments/kubernetes/secrets.yaml
   kubectl apply -k deployments/kubernetes/
   kubectl apply -f deployments/kubernetes/migrate-job.yaml
   ```

## 3. Cloudflare Zero Trust Tunnel & Edge Protection

See [deployments/cloudflare/README.md](../deployments/cloudflare/README.md) for:
- Provisioning `cloudflare_zero_trust_tunnel_cloudflared`, proxied DNS CNAME, strict TLS 1.2/1.3 settings, and `/metrics` WAF rules with Terraform (`deployments/cloudflare/terraform/`)
- Running `cloudflared` in Docker Compose or Kubernetes without opening public origin ports
- Optional Cloudflare Worker edge proxy (`deployments/cloudflare/worker/`)

## 4. Database Backup & Restore

```sh
# Backup
pg_dump "$MAILSENTINEL_DATABASE_DSN" --format=custom --file="mailsentinel-$(date +%F).dump"

# Restore
pg_restore --clean --if-exists --no-owner --dbname="$MAILSENTINEL_DATABASE_DSN" mailsentinel-YYYY-MM-DD.dump
```
