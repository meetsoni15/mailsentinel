# CLI Reference

Build or install the CLI:

```sh
go build -o bin/mailsentinel ./cmd/cli
```

## Global Flags

- `--format` (`-f`): Output format (`text`, `json`, `yaml`, `csv`)
- `--timeout`: Request/DNS timeout (default `10s`)
- `--resolver`: Custom DNS server (`host:port`)
- `--config`: Path to YAML config file (`MAILSENTINEL_CONFIG`)
- `--api-url` / `--api-key`: Optional remote API integration mode

## Commands

| Command | Description | Example |
|---|---|---|
| `email check <addr>` | Validate syntax, disposable/free/role flags, homoglyphs, typo similarity & MX | `mailsentinel email check user@example.com` |
| `email analyze <addr>` | Full email + domain posture assessment | `mailsentinel email analyze user@example.com -f json` |
| `domain check <domain>` | Domain DNS, MX & authentication check | `mailsentinel domain check example.com` |
| `domain analyze <domain>` | Complete domain posture, RDAP & security scoring | `mailsentinel domain analyze example.com -f yaml` |
| `domain dns <domain>` | Raw A, AAAA, MX, NS, TXT, CAA, SOA & DNSSEC lookup | `mailsentinel domain dns example.com` |
| `domain mx <domain>` | Mail exchanger analysis | `mailsentinel domain mx example.com` |
| `domain spf <domain>` | Recursive SPF validation & lookup count check | `mailsentinel domain spf example.com` |
| `domain dkim <domain> --selector <s>` | Selector-specific DKIM key & algorithm check | `mailsentinel domain dkim example.com --selector selector1` |
| `domain dmarc <domain>` | DMARC policy, alignment & reporting validation | `mailsentinel domain dmarc example.com` |
| `ip check <ip>` | IP rDNS, FCrDNS, DNSBL & RDAP network lookup | `mailsentinel ip check 93.184.216.34` |
| `ip reputation <ip>` | Full IP reputation assessment | `mailsentinel ip reputation 8.8.8.8 -f json` |
| `report <domain>` | Structured report export | `mailsentinel report example.com -f csv` |
| `monitor add <domain>` | Register domain for monitoring via `--api-url` | `mailsentinel monitor add example.com` |
