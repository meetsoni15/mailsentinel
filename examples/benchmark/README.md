# 10,000-Email Corpus & Benchmark

This directory contains a reproducible 10,000-email test corpus ([`emails_10k.txt`](emails_10k.txt)), full per-address evaluation results ([`results_10k.csv`](results_10k.csv)), aggregate JSON metrics + representative category payloads ([`summary_10k.json`](summary_10k.json)), and the concurrent benchmark runner ([`main.go`](main.go)).

## Run Yourself

```sh
go run ./examples/benchmark -count=10000 -out=examples/benchmark
```

## Observed 10,000-Email Benchmark Results

Measured with `go run ./examples/benchmark -count=10000 -out=examples/benchmark` (8 workers, deterministic offline DNS resolver so no external DNS traffic is sent):

| Metric | Observed Value |
|---|---|
| **Emails Evaluated** | `10,000` |
| **Total Duration** | `139 ms` |
| **Throughput** | `71,640 emails/sec` |
| **Syntax Valid / Invalid** | `9,500` / `500` |
| **Disposable Domains Detected** | `1,250` |
| **Role-Based Prefixes** | `1,000` |
| **Free Providers / Plus-Addressed** | `1,000` / `500` |
| **IDN / Unicode Domains** | `1,000` |
| **Unicode Homoglyphs Detected** | `500` |
| **Typo Lookalikes Flagged** | `750` |
| **Average Email Quality Score** | `82.7 / 100` |
| **Score Distribution** | `80–100`: `7,250` · `50–79`: `1,750` · `0–49`: `1,000` |
