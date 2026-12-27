# Quick Start

Get up and running in under 5 minutes in CLI mode, standalone library mode, or full SaaS platform mode.

## 1. CLI Checks

```sh
mailsentinel email check alice@example.com
mailsentinel domain analyze example.com --format json
mailsentinel domain spf example.com
mailsentinel domain dkim example.com --selector selector1
mailsentinel domain dmarc example.com
mailsentinel ip reputation 8.8.8.8 --format yaml
```

## 2. Python / Node.js Quick Check

**Python (`pip install mailsentinel`)**:

```python
from mailsentinel import Scanner

with Scanner(timeout_ms=5000, enable_rdap=True) as scanner:
    res = scanner.check_email("user@mailinator.com")
    print(res["syntax_valid"], res["is_disposable"], res["score"]["value"])
```

**Node.js (`npm install @meetsoni15/mailsentinel`)**:

```js
import { Scanner } from "@meetsoni15/mailsentinel";

const scanner = new Scanner({ timeout_ms: 5000, enable_rdap: true });
console.log(scanner.checkEmail("user@mailinator.com"));
scanner.close();
```

## 3. Full SaaS Stack (Docker Compose)

```sh
cp .env.example .env
# Replace MAILSENTINEL_JWT_SECRET, MAILSENTINEL_HMAC_SECRET, and POSTGRES_PASSWORD
docker compose up -d --build
```

1. Open `http://127.0.0.1:8080/register` to create your organization account.
2. Explore `/dashboard`, `/email`, `/domain`, `/ip`, `/monitoring`, `/dmarc`, `/threats`, and `/settings`.
3. Generate an organization API key under **Settings** and query the REST API:

```sh
curl -sS http://127.0.0.1:8080/api/v1/email/check \
  -H "X-API-Key: ms_live_YOUR_KEY" \
  -H "Content-Type: application/json" \
  -d '{"email":"hello@example.com"}'
```
