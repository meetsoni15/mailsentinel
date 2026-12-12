# REST API Reference

All endpoints live under `/api/v1` and are formally specified in [openapi.yaml](openapi.yaml).

## Authentication

Two mechanisms are supported on protected routes:

- **JWT Bearer Token**: `Authorization: Bearer <access_token>` (obtained from `/api/v1/auth/register`, `/api/v1/auth/login`, or `/api/v1/auth/refresh`)
- **Organization API Key**: `X-API-Key: ms_live_<token>` (created under `/api/v1/orgs/{id}/apikeys`, scoped via permissions such as `checks:run`, `domains:read`, `domains:write`, `results:read`, `org:admin`)

## Key Endpoints

- **Probes & Metrics**: `GET /api/v1/health`, `GET /api/v1/ready`, `GET /metrics`
- **Intelligence Checks**:
  - `POST /api/v1/email/check` (optional `"store_history": true` stores HMAC hash only)
  - `POST /api/v1/domain/analyze`
  - `POST /api/v1/domain/reputation`
  - `POST /api/v1/domain/authentication`
  - `POST /api/v1/ip/reputation`
  - `GET /api/v1/results/{id}`
- **Domains & Monitoring**:
  - `GET /api/v1/domains`, `POST /api/v1/domains`, `DELETE /api/v1/domains/{id}`
  - `GET /api/v1/domains/{id}/history`, `GET /api/v1/domains/{id}/findings`
  - `POST /api/v1/domains/{id}/monitor`
  - `GET /api/v1/monitoring/events`
- **Alerts & Channels**:
  - `GET /api/v1/alerts`, `POST /api/v1/alerts/{id}/acknowledge`
  - `GET /api/v1/alert-channels`, `POST /api/v1/alert-channels`, `DELETE /api/v1/alert-channels/{id}`
- **DMARC & Dashboard**:
  - `POST /api/v1/dmarc/reports`, `GET /api/v1/dmarc/reports`
  - `GET /api/v1/dashboard/overview`
